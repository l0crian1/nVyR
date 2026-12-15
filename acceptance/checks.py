"""Independent native observations for the combined boot configuration."""

import ipaddress
import json
from pathlib import Path
import socket
import time
import uuid

from nvyr.config_session import ConfigurationSession
from nvyr.helpers import container_accounts, container_config, cpu_settings, dhcp_hosts, kea, logging_runtime, qat, service_vrf
from nvyr.helpers.process import cmd, rc_cmd
from nvyr.helpers.interfaces import manager
from nvyr.tree import lookup
from smoketests.assertions import (
    assert_equal, assert_in, assert_not_in, assert_link, assert_link_addresses,
    assert_vlan, assert_bridge, assert_bridge_port, assert_bridge_vlans, assert_bridge_mac,
    assert_kernel_route, assert_kernel_route_absent, assert_kernel_multipath_weights, assert_local_route,
    assert_frr_routes, assert_bgp_neighbor, assert_bgp_path, assert_frr_policy_commands,
    assert_firewall_object, assert_firewall_rule, assert_firewall_rule_absent, firewall_rule_packets,
    assert_container_running, assert_dhcp_client_options, assert_dhcp_lease,
    assert_dhcp_default_route, assert_log_output, assert_operational_output,
)
from smoketests.firewall_support import send_firewall_udp
from smoketests.support import wait_for
from acceptance.feature_checks import (
    check_kernel_settings, check_interface_ip_options, check_vrf_conntrack, check_ntp,
    check_firewall_inet, check_firewall_ingress_ipv4, check_firewall_ingress_ipv6,
    check_firewall_source_validation_ipv4, check_firewall_source_validation_ipv6,
    check_firewall_timeout_policies, check_firewall_helpers,
    check_firewall_modifications_ipv4, check_firewall_modifications_ipv6, check_firewall_map_defaults,
)


class CheckSkipped(Exception):
    """A check cannot run because an optional lab prerequisite is unavailable."""


def require_carrier(port):
    """Only missing physical carrier may skip IPv6 readiness, not a broken link."""
    def linked():
        link = json.loads(cmd(['ip', '-j', 'link', 'show', 'dev', port]))[0]
        if 'UP' not in link['flags']:
            raise RuntimeError(f'{port} is administratively down; the baseline requires it enabled')
        return 'LOWER_UP' in link['flags']

    try:
        wait_for(linked, bool, description=f'{port} physical carrier', timeout=2)
    except AssertionError:
        raise CheckSkipped(f'{port} has no carrier; connect a cable or loopback adapter '
                           'for physical IPv6/VLAN address checks') from None


def check_kernel_release(options):
    """The running kernel must match the image's pinned package, not an older boot entry."""
    lock = json.loads(Path('/usr/share/nvyr/kernel-sources.lock').read_text())
    release = lock['version'] + lock['local_version']
    assert_equal(cmd(['uname', '-r']).strip(), release)
    package = 'linux-image-' + release
    assert_equal(cmd(['dpkg-query', '-W', '-f=${Version}', package]).strip(), lock['package_version'])
    assert_operational_output('show system packages ' + package, package, lock['package_version'])


def check_operational_inventory(options):
    """Installed operational dispatch can read build attribution, license and script metadata."""
    assert_operational_output('show version', 'Version', 'L0crian', 'https://github.com/')
    assert_operational_output('show license | no-more', 'MIT License', 'Permission is hereby granted')
    assert_operational_output('show system config script-priority | no-more',
                              'firewall', 'name-server')


def check_system_hostname(options):
    """Check the OS hostname against the effective setting, separately from FRR policy."""
    with ConfigurationSession() as config:
        configuration = config.get_config()
    assert_equal(socket.gethostname(), lookup(configuration, ('system', 'host-name'), 'nvyr'))


def check_static_host_mapping(options):
    """Resolve the saved dual-stack mapping and its alias through the system resolver."""
    for name in ('boot-host.example.test', 'boot-alias.example.test'):
        results = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        assert_equal({item[4][0] for item in results}, {'192.0.2.42', '2001:db8::42'})


def check_system_timezone(options):
    """Both host timezone files select the saved local-time policy after reboot."""
    with ConfigurationSession() as config:
        zone = lookup(config.get_config(), ('system', 'time-zone'), 'UTC')
    assert_equal(Path('/etc/timezone').read_text().strip(), zone)
    assert_equal(Path('/etc/localtime').resolve(), (Path('/usr/share/zoneinfo') / zone).resolve())
    assert_operational_output('show date', cmd(['date', '+%Z']).strip())


def check_system_tasks(options):
    """The saved audit schedule must be armed both before and after reboot."""
    assert_equal(cmd(['systemctl', 'is-active', 'nvyr-task-system-op-BOOT-AUDIT.timer']).strip(), 'active')
    assert_operational_output('show system tasks BOOT-AUDIT', 'BOOT-AUDIT', 'Armed')
    assert_operational_output('show system tasks BOOT-INTERVAL', 'BOOT-INTERVAL', 'Disabled')
    assert_equal(cmd(['systemctl', 'show', 'nvyr-task-system-exec-BOOT-INTERVAL.service',
                      '-p', 'User', '--value']).strip(), 'nvyr-boot-apps')


def check_rootless_network(options):
    """The same saved UID must run a workload on its private bridge after reboot."""
    owner = container_accounts.identify('nvyr-boot-apps')
    with ConfigurationSession() as config:
        assert_equal(owner.uid, int(config.get_config()['system']['service-account'][owner.name]['uid']))
    network, = json.loads(cmd(owner.command(['podman', 'network', 'inspect', 'BOOTPRIVATE'])))
    assert_equal([item['subnet'] for item in network['subnets']], ['198.18.222.0/28'])
    assert_equal(rc_cmd(['podman', 'network', 'exists', 'BOOTPRIVATE'])[0], 1)
    container = assert_container_running('BOOTUSER', owner=owner)
    assert_equal(container['NetworkSettings']['Networks']['BOOTPRIVATE']['IPAddress'], '198.18.222.2')
    assert_equal(Path(f"/proc/{container['State']['Pid']}").stat().st_uid, owner.uid)


def check_cpu_policy(options):
    """Saved CPU overrides, or the hardware-supported boot policy, survive reboot."""
    with ConfigurationSession() as config:
        settings = lookup(config.get_config(), ('system', 'cpu'), {})
    records = cpu_settings.inventory()
    if not records:
        raise CheckSkipped('CPU frequency controls are not exposed by this host')
    for record in records:
        expected = settings.get('governor')
        if expected is None and 'performance' in record['governors']:
            expected = 'performance'
        if expected is not None:
            assert_equal(record['governor'], expected)
        if 'energy-performance' in settings:
            assert_equal(record['energy-performance'], settings['energy-performance'].replace('-', '_'))


def check_vrfs(options):
    """Both routing domains must be recreated with their own tables."""
    assert_link('BOOTLEFT', kind='vrf', table=41995, up=True)
    assert_link('BOOTRIGHT', kind='vrf', table=41996, up=True)


def check_ethernet(options):
    """The selected physical port retains its VRF, MTU, alias, and Linux group."""
    assert_link(options['ethernet'], mtu=1400, master='BOOTRIGHT', group=195,
                description='Boot acceptance spare port', up=True)


def check_ethernet_ipv4(options):
    """Validate IPv4 on the physical port and its VLAN child."""
    assert_link_addresses(options['ethernet'], '198.18.205.1/24')
    assert_link_addresses(options['ethernet'] + '.195', '198.18.206.1/24')


def check_ethernet_ipv6(options):
    """Validate IPv6 on the physical port and its VLAN child."""
    require_carrier(options['ethernet'])
    assert_link_addresses(options['ethernet'], '2001:db8:205::1/64')
    assert_link_addresses(options['ethernet'] + '.195', '2001:db8:206::1/64')


def check_vlans(options):
    """Each supported parent type must recreate its VLAN and its VRF membership."""
    assert_vlan(options['ethernet'] + '.195', options['ethernet'], 195, master='BOOTRIGHT')
    assert_vlan('veth995.195', 'veth995', 195, master='BOOTLEFT')
    assert_vlan('veth997.195', 'veth997', 195, master='BOOTRIGHT')
    assert_vlan('br995.195', 'br995', 195, master='BOOTLEFT')


def check_vlan_ipv4_traffic(options):
    """A tagged packet crosses the veth pair between the two routing domains."""
    cmd(['ip', 'vrf', 'exec', 'BOOTLEFT', 'ping', '-4', '-c', '1', '-W', '3', '198.18.209.2'])


def check_vlan_ipv6_traffic(options):
    """Verify IPv6 neighbor discovery and forwarding over the recreated VLAN pair."""
    cmd(['ip', 'vrf', 'exec', 'BOOTLEFT', 'ping', '-6', '-c', '1', '-W', '3', '2001:db8:209::2'])


def check_loopback_ipv4(options):
    """The configured identity coexists with the protected system loopback address."""
    assert_link_addresses('lo', '127.0.0.1/8', '198.18.207.1/32')


def check_loopback_ipv6(options):
    """The IPv6 identity coexists with ::1 after startup reconciliation."""
    assert_link_addresses('lo', '::1/128', '2001:db8:207::1/128')


def check_dummy_and_disabled(options):
    """Active and deliberately disabled links must recover different admin states."""
    assert_link('dum995', kind='dummy', description='Boot acceptance default VRF', up=True)
    assert_link('dum996', kind='dummy', master='BOOTLEFT', up=True)
    assert_link('dum992', kind='dummy', description='Disabled at boot', up=False)


def check_veth_pair(options):
    """Peer relationships and VRF attachments must be valid in both directions."""
    assert_link('veth995', kind='veth', peer='veth997', mtu=1400, master='BOOTLEFT', up=True)
    assert_link('veth997', kind='veth', peer='veth995', mtu=1400, master='', up=True)


def check_bond(options):
    """The bond must recover its member and failover policy after boot."""
    assert_link('dum994', master='bond995', up=True)
    data = assert_link('bond995', kind='bond', up=True)['linkinfo']['info_data']
    assert_equal(data['mode'], 'active-backup')
    assert_equal(data['miimon'], 100)
    assert_equal(Path('/sys/class/net/bond995/bonding/primary').read_text().strip(), 'dum994')


def check_bridge(options):
    """Inspect bridge properties, not just a link with the right name."""
    assert_link('br995', kind='bridge', master='BOOTLEFT', group=197, mtu=1400)
    assert_bridge('br995', vlan_filtering=1, vlan_default_pvid=0, stp_state=1,
                  priority=4096, hello_time=200, forward_delay=1000, max_age=1200,
                  ageing_time=60000, fdb_max_learned=100, no_linklocal_learn=1)


def check_bridge_ports(options):
    """Access/trunk membership, port policy and the static FDB survive reboot."""
    assert_bridge_vlans('dum998', {195: (True, True)})
    assert_bridge_vlans('dum999', {195: (False, False)})
    assert_bridge_vlans('br995', {195: (False, False)})
    assert_bridge_port('dum998', cost=500, priority=16, guard=True, root_block=True,
                      learning=False, hairpin=True, isolated=True)
    assert_bridge_port('dum999', flood=False)
    assert_bridge_mac('br995', '02:00:00:19:95:10', port='dum999', vlan=195)


def check_bridge_multicast(options):
    """Multicast querier/version settings are restored into the kernel bridge."""
    assert_bridge('br995', mcast_querier=1, mcast_igmp_version=3,
                  mcast_mld_version=2, mcast_stats_enabled=1, mcast_router=2)


def check_static_ipv4(options):
    """FRR and the kernel agree on discard, preferred gateway and interface routes."""
    assert_local_route('192.0.2.231/32', table='local', device='lo')
    assert_frr_routes('ip route 198.18.197.0/24 blackhole')
    assert_kernel_route('198.18.197.0/24', 'blackhole')
    assert_kernel_route('198.18.198.0/24', 'via 198.18.195.2', 'dev dum995')
    assert_kernel_route('198.18.201.0/24', 'dev dum995')
    assert_kernel_route_absent('198.18.200.0/24')


def check_static_ipv6(options):
    """IPv6 includes source-specific forwarding and an explicitly disabled prefix."""
    assert_frr_routes('ipv6 route 2001:db8:197::/64 reject')
    assert_kernel_route('2001:db8:197::/64', 'unreachable')
    assert_kernel_route('2001:db8:198::/64', 'via 2001:db8:195::2', 'dev dum995')
    assert_kernel_route('2001:db8:201::/64', 'dev dum995', source='2001:db8:195::/64')
    assert_kernel_route_absent('2001:db8:200::/64')


def check_multipath_ipv4(options):
    """Both weighted IPv4 next hops must appear, not just the first usable path."""
    assert_kernel_multipath_weights('198.18.199.0/24', {('198.18.195.2', 'dum995'): 2,
                                                      ('198.18.195.3', 'dum995'): 3})


def check_multipath_ipv6(options):
    """Both weighted IPv6 next hops must appear after the daemon reload."""
    assert_kernel_multipath_weights('2001:db8:199::/64', {('2001:db8:195::2', 'dum995'): 2,
                                                         ('2001:db8:195::3', 'dum995'): 3})


def check_vrf_static_ipv4(options):
    """Check both ordinary VRF routing and resolution through the default VRF."""
    assert_kernel_route('198.18.202.0/24', 'via 198.18.196.2', 'dev dum996', vrf='BOOTLEFT')
    assert_kernel_route('198.18.210.0/24', 'via 198.18.195.2', 'dev dum995', vrf='BOOTRIGHT')


def check_vrf_static_ipv6(options):
    """IPv6 cross-VRF next-hop resolution must be reconstructed as well."""
    assert_kernel_route('2001:db8:202::/64', 'via 2001:db8:196::2', 'dev dum996', vrf='BOOTLEFT')
    assert_kernel_route('2001:db8:210::/64', 'via 2001:db8:195::2', 'dev dum995', vrf='BOOTRIGHT')


def check_routing_policies(options):
    """ACLs, prefix filters and named community/AS-path providers reach FRR."""
    assert_frr_policy_commands('access-list BOOTACL seq 10 permit 198.18.0.0 0.0.255.255',
                               'ipv6 access-list BOOTACL seq 10 permit 2001:db8::/32',
                               'ip prefix-list BOOTPREFIX seq 10 permit 198.18.0.0/15 ge 24 le 32',
                               'ipv6 prefix-list BOOTPREFIX seq 10 permit 2001:db8::/32 ge 48 le 128',
                               'route-map BOOTIN permit 10', 'match as-path BOOTAS',
                               'set local-preference 250', 'call BOOTCALL')


def check_bgp_ipv4_session(options):
    """Both ends must establish a new IPv4 session, not merely retain a configured peer."""
    assert_bgp_neighbor('BOOTLEFT', '198.18.192.2')
    assert_bgp_neighbor('default', '198.18.192.1')


def check_bgp_ipv6_session(options):
    """IPv6 activation and peer-group inheritance must produce established peers."""
    assert_bgp_neighbor('BOOTLEFT', '2001:db8:192::2')
    assert_bgp_neighbor('default', '2001:db8:192::1')


def check_bgp_ipv4_policy_result(options):
    """Policy attributes, main/VRF installation and traffic work in both directions."""
    assert_bgp_path('default', 'ipv4', '198.18.208.0/24', attributes={
        'locPrf': 250, 'community.string': '65095:100', 'largeCommunity.string': '65095:100:200'})
    assert_kernel_route('198.18.208.0/24', 'proto bgp', 'via 198.18.192.1')
    assert_bgp_path('BOOTLEFT', 'ipv4', '198.18.195.0/24', attributes={
        'locPrf': 240, 'community.string': '65095:100', 'largeCommunity.string': '65095:100:200'})
    assert_kernel_route('198.18.195.0/24', 'proto bgp', 'via 198.18.192.2', vrf='BOOTLEFT')

    cmd(['ping', '-4', '-I', '198.18.195.1', '-c', '1', '-W', '3', '198.18.208.1'])
    cmd(['ip', 'vrf', 'exec', 'BOOTLEFT', 'ping', '-4', '-I', '198.18.208.1',
         '-c', '1', '-W', '3', '198.18.195.1'])


def check_bgp_ipv6_policy_result(options):
    """IPv6 policy and route installation must recover independently of IPv4."""
    assert_bgp_path('default', 'ipv6', '2001:db8:208::/64', attributes={
        'locPrf': 250, 'community.string': '65095:100', 'largeCommunity.string': '65095:100:200'})
    assert_kernel_route('2001:db8:208::/64', 'proto bgp', 'dev veth997')
    assert_bgp_path('BOOTLEFT', 'ipv6', '2001:db8:195::/64', attributes={
        'locPrf': 240, 'community.string': '65095:100', 'largeCommunity.string': '65095:100:200'})
    assert_kernel_route('2001:db8:195::/64', 'proto bgp', 'dev veth995', vrf='BOOTLEFT')

    cmd(['ping', '-6', '-I', '2001:db8:195::1', '-c', '1', '-W', '3', '2001:db8:208::1'])
    cmd(['ip', 'vrf', 'exec', 'BOOTLEFT', 'ping', '-6', '-I', '2001:db8:208::1',
         '-c', '1', '-W', '3', '2001:db8:195::1'])


def check_bgp_unicast_options(options):
    """New peer options recover as negotiated behavior and exact native configuration."""
    from smoketests.assertions import assert_bgp_commands

    peer = assert_bgp_neighbor('BOOTLEFT', '198.18.192.2')
    assert peer['localRole'] == 'provider'
    assert peer['remoteRole'] == 'customer'
    assert peer['bgpTcpMssConfigured'] == 1200
    assert_bgp_commands('neighbor 198.18.192.1 maximum-prefix 1000 90 warning-only force',
                        'neighbor 198.18.192.1 filter-list BOOTAS in', vrf='default', family='ipv4')
    assert_bgp_commands('neighbor 2001:db8:192::1 maximum-prefix 1000 90 warning-only force',
                        'neighbor 2001:db8:192::1 filter-list BOOTAS in', vrf='default', family='ipv6')
    assert_bgp_commands('neighbor 198.18.207.2 local-as 65197 no-prepend replace-as dual-as',
                        'neighbor dum995 interface v6only remote-as external',
                        'neighbor fe80::995 interface dum995', vrf='default')


def server_configuration(family, vrf):
    """Read the live Kea control socket; a config file alone is insufficient."""
    path = kea.RUNTIME / (kea.instance_name(family, vrf) + '.sock')
    return kea.control(path, 'config-get')['arguments'][f'Dhcp{family}']


def check_dhcp4_server(options):
    """The default instance retains inherited options, disjoint pools and reservation."""
    server = server_configuration(4, 'default')
    assert_equal(server['valid-lifetime'], 43200)
    assert_equal(server['interfaces-config']['dhcp-socket-type'], 'udp')
    subnet = server['shared-networks'][0]['subnet4'][0]
    assert_equal(len(subnet['pools']), 4)
    assert_equal([pool['client-classes'] for pool in subnet['pools']],
                 [['HA_BOOT1'], ['HA_BOOT2'], ['HA_BOOT1'], ['HA_BOOT2']])
    assert_equal(subnet['reservations'][0]['ip-address'], '198.18.195.50')
    assert_equal(subnet['valid-lifetime'], 21600)


def check_dhcp_hostfile_hook(options):
    """The default Kea daemon reloads its hostfile hook and the expiry timer is active."""
    for family in (4, 6):
        server = server_configuration(family, 'default')
        assert_equal(dhcp_hosts.enabled({f'Dhcp{family}': server}), True)
    assert_equal(Path(dhcp_hosts.HOOK_SCRIPT).is_file(), True)
    assert_equal(cmd(['systemctl', 'is-active', 'nvyr-dhcp-hosts.timer']).strip(), 'active')


def check_dhcp6_server(options):
    """The default DHCPv6 server has the correct lifetime and interface selector."""
    server = server_configuration(6, 'default')
    assert_equal(server['preferred-lifetime'], 21600)
    assert_equal(server['valid-lifetime'], 43200)
    network = server['shared-networks'][0]
    assert_equal(network['interface'], 'dum995')
    assert_in('ntp-server', [option['name'] for option in network['option-data']])
    subnet = network['subnet6'][0]
    assert_in('2001:db8:195::50', subnet['reservations'][0]['ip-addresses'])
    assert_in('2001:db8:601::/56', subnet['reservations'][0]['prefixes'])
    pool, = subnet['pd-pools']
    assert_equal((pool['prefix'], pool['prefix-len'], pool['delegated-len']), ('2001:db8:600::', 48, 56))


def check_vrf_dhcp4_server(options):
    """A second IPv4 instance binds the recreated VRF member and its own lease scope."""
    server = server_configuration(4, 'BOOTLEFT')
    # Kea omits this native default from config-get when no override was supplied.
    assert_equal(server['interfaces-config'].get('dhcp-socket-type', 'raw'), 'raw')
    assert_equal(server['shared-networks'][0]['subnet4'][0]['subnet'], '198.18.193.0/24')


def check_vrf_dhcp6_server(options):
    """Derived interface selection remains deterministic after links are recreated."""
    server = server_configuration(6, 'BOOTLEFT')
    assert_equal(server['shared-networks'][0]['interface'], 'veth993')


def check_dhcp_ha(options):
    """HA roles, listener ports and pool ownership survive boot without a live peer."""
    server4 = server_configuration(4, 'default')
    ha4 = server4['hooks-libraries'][1]['parameters']['high-availability'][0]
    assert_equal(ha4['mode'], 'load-balancing')
    assert_equal(ha4['this-server-name'], 'BOOT1')
    assert_equal(ha4['peers'][0]['url'], 'http://198.18.195.1:8005/')

    server6 = server_configuration(6, 'default')
    ha6 = server6['hooks-libraries'][1]['parameters']['high-availability'][0]
    assert_equal(ha6['mode'], 'hot-standby')
    assert_equal(ha6['peers'][0]['url'], 'http://[2001:db8:195::1]:9006/')
    assert_equal(ha6['peers'][1]['url'], 'http://[2001:db8:195::2]:9007/')
    assert_equal(len(server6['shared-networks'][0]['subnet6'][0]['pools']), 1)

    vrf = server_configuration(6, 'BOOTLEFT')
    ha_vrf = vrf['hooks-libraries'][1]['parameters']['high-availability'][0]
    assert_equal(ha_vrf['this-server-name'], 'BOOT2')
    peers = {peer['name']: peer for peer in ha_vrf['peers']}
    assert_equal(peers['BOOTCOPY']['auto-failover'], False)
    assert_equal(vrf['shared-networks'][0]['subnet6'][0]['pools'][0]['client-classes'], ['HA_BOOT1'])


def check_dhcp_client_lease(options):
    """A configured client must obtain its reservation from the configured server."""
    client = json.loads(cmd(['dhcp6.nvyr.op', 'show', '--interface', 'br994', '--raw']))['br994']
    assert_equal(client['vrf'], 'BOOTRIGHT')
    assert client['duid'].startswith('00:04:')
    lease = assert_dhcp_lease('br994')
    assert_equal(lease['address'], '198.18.193.50/24')
    assert_dhcp_default_route('br994', distance=210)
    assert_dhcp_client_options('br994', **{'host-name': 'boot-client', 'vendor-class-id': 'nvyr-acceptance'})


def check_dhcpv6_delegation(options):
    """Acquire an address and two PDs, then observe the LAN's SLAAC address and default route."""
    lease = wait_for(lambda: manager.request('dhcp6-status')['br993'],
                     lambda value: len(value.get('entries', ())) == 3 and bool(value.get('lans')),
                     description='boot DHCPv6 address and two delegations', timeout=60)
    assert_equal(lease['errors'], [])
    prefixes = {entry['id']: ipaddress.IPv6Network(entry['prefix'])
                for entry in lease['entries'] if entry['type'] == 'IA_PD'}
    assert_equal(set(prefixes), {'0', '1'})
    assert not prefixes['0'].overlaps(prefixes['1'])
    for prefix in prefixes.values():
        assert_equal(prefix.prefixlen, 56)
        assert prefix.subnet_of(ipaddress.IPv6Network('2001:db8:610::/48'))

    wan = next(entry['prefix'] for entry in lease['entries'] if entry['type'] == 'IA_NA')
    assert_link_addresses('br993', wan)
    address = ipaddress.IPv6Address(int(prefixes['1'].network_address) + (10 << 64) + 254)
    assert_equal(lease['lans'][0]['address'], f'{address}/64')
    assert_link_addresses('veth983', f'{address}/64')
    network = ipaddress.IPv6Interface(f'{address}/64').network

    def station_addresses():
        link = json.loads(cmd(['ip', '-j', '-6', 'address', 'show', 'dev', 'veth984']))[0]
        return [entry['local'] for entry in link['addr_info'] if not entry.get('tentative')]

    wait_for(station_addresses, lambda values: any(ipaddress.IPv6Address(value) in network for value in values),
             description='boot downstream SLAAC address', timeout=40)
    wait_for(lambda: json.loads(cmd(['ip', '-j', '-6', 'route', 'show', 'vrf', 'BOOTRIGHT', 'default'])),
             lambda routes: any(route.get('dev') == 'veth984' and route.get('protocol') == 'ra' for route in routes),
             description='boot downstream RA default route', timeout=40)
    cmd(['ip', 'vrf', 'exec', 'BOOTRIGHT', 'ping', '-6', '-c', '1', '-W', '2', str(address)])

    dns = wait_for(lambda: manager.request('dns-status'),
                   lambda value: any(item['interface'] == 'br993' for item in value.get('search', ())),
                   description='boot delegated uplink resolver data')
    assert_in({'server': '2001:db8:211::1', 'source': 'DHCPv6', 'interface': 'br993'}, dns['servers'])
    assert_in({'domain': 'pd.boot.example', 'source': 'DHCPv6', 'interface': 'br993'}, dns['search'])


def check_container_workload(options):
    """Check running state, entrypoint, hostname and resource limits in Podman."""
    container = assert_container_running('BOOTBOX')
    assert_equal(container['Config']['Entrypoint'], ['sleep'])
    assert_equal(container['HostConfig']['Memory'], 128 * 1024 * 1024)
    assert_equal(container['HostConfig']['PidsLimit'], 64)
    assert_equal(container['HostConfig']['Dns'], ['1.1.1.1'])
    assert_equal(cmd(['podman', 'exec', 'BOOTBOX', 'hostname']).strip(), 'boot-box')
    assert_in('CAP_NET_ADMIN', container['EffectiveCaps'])
    assert_in('no-new-privileges', container['HostConfig']['SecurityOpt'])


def check_container_network_ipv4(options):
    """Check both Netavark attachments, their static addresses, naming and VRF bridge."""
    container = assert_container_running('BOOTBOX')
    networks = container['NetworkSettings']['Networks']
    assert_equal(networks['BOOTNET']['IPAddress'], '198.18.203.10')
    assert_equal(networks['BOOTVRF']['IPAddress'], '198.18.204.10')
    assert_link('pc-BOOTBOX-0', kind='veth', master='pn-BOOTNET')
    assert_link('pc-BOOTBOX-1', kind='veth', master='pn-BOOTVRF')
    assert_link('pn-BOOTVRF', kind='bridge', master='BOOTRIGHT', mtu=1400)


def check_container_network_ipv6(options):
    """The dual-stack attachment must restore its IPv6 address too."""
    container = assert_container_running('BOOTBOX')
    assert_equal(container['NetworkSettings']['Networks']['BOOTNET']['GlobalIPv6Address'], '2001:db8:203::10')


def workload_net(name):
    """Run the router's network tools inside the live workload's network namespace."""
    pid = assert_container_running(name)['State']['Pid']
    return ['nsenter', '-t', str(pid), '-n']


def check_container_routes(options):
    net = workload_net('BOOTBOX')
    defaults = json.loads(cmd([*net, 'ip', '-j', '-4', 'route', 'show', 'default']))
    assert_equal({(r['dev'], r['gateway'], r['metric']) for r in defaults},
                 {('primary0', '198.18.203.1', 100), ('guest0', '198.18.204.1', 200)})
    for destination, device, gateway in [('192.0.2.42', 'primary0', '198.18.203.1'),
                                          ('198.18.211.1', 'guest0', '198.18.204.1')]:
        route, = json.loads(cmd([*net, 'ip', '-j', 'route', 'get', destination]))
        assert_equal((route['dev'], route['gateway']), (device, gateway))


def check_container_direct_networks(options):
    net = workload_net('BOOTEDGE')
    assert_bridge_vlans('pc-BOOTEDGE-0', {95: (True, True)})
    links = {link['ifname']: link for link in json.loads(cmd([*net, 'ip', '-j', '-d', 'addr', 'show']))}
    with ConfigurationSession() as config:
        generated = config.get_config()['container']['name']['BOOTEDGE']['network']['BOOTMAC']['mac-address']
    assert_equal(links['mac0']['address'], generated)
    assert_equal(links['ip0']['address'], Path('/sys/class/net/veth977.96/address').read_text().strip())
    for dev, kind, subnet in [('access0', 'veth', 218), ('mac0', 'macvlan', 219), ('ip0', 'ipvlan', 220)]:
        link = links[dev]
        assert_equal(link['linkinfo']['info_kind'], kind)
        assert_in(f'198.18.{subnet}.30', [addr['local'] for addr in link['addr_info']])
        cmd([*net, 'ping', '-I', dev, '-c', '1', '-W', '2', f'198.18.{subnet}.1'])


def check_container_dependency(options):
    child = assert_container_running('BOOTCHILD')
    provider = assert_container_running('BOOTEDGE')
    assert_equal(Path(f"/proc/{child['State']['Pid']}/ns/net").stat().st_ino,
                 Path(f"/proc/{provider['State']['Pid']}/ns/net").stat().st_ino)
    assert_equal(assert_container_running('BOOTBOX')['State']['Health']['Status'], 'healthy')
    for relation in ('Requires', 'After'):
        units = cmd(['systemctl', 'show', container_config.unit_name('BOOTCHILD') + '.service', '-P', relation])
        assert_in(container_config.unit_name('BOOTBOX') + '.service', units.split())


def check_bridge_firewall_packets(options):
    """The same bridge ports must deliver IPv6 and count the dropped IPv4 probe."""
    def drops():
        chain = json.loads(cmd(['nft', '-j', 'list', 'chain', 'bridge', 'nvyr_filter', 'bridge_forward']))
        rule = next(row['rule'] for row in chain['nftables']
                    if row.get('rule', {}).get('comment', '').startswith('41975|'))
        return next(expr['counter']['packets'] for expr in rule['expr'] if 'counter' in expr)

    net = workload_net('BOOTBOX')
    assert_container_running('BOOTAPP')
    cmd([*net, 'ping', '-6', '-I', 'primary0', '-c', '1', '-W', '2', '2001:db8:203::20'])
    before = drops()
    status, output = rc_cmd([*net, 'ping', '-4', '-I', 'primary0', '-c', '1', '-W', '1', '198.18.203.20'])
    assert_equal(status, 1, msg=output)
    assert drops() > before, 'The switched IPv4 probe missed bridge forward rule 41975'


def check_container_persistence(options):
    """Read the preboot sentinel through the mount; verification never creates it."""
    assert_equal(cmd(['podman', 'exec', 'BOOTBOX', 'cat', '/data/sentinel']).strip(), options['assets'])
    assert_equal(cmd(['podman', 'exec', 'BOOTBOX', 'stat', '-c', '%u:%g:%a', '/data']).strip(), '0:0:750')
    assert_equal(cmd(['podman', 'exec', 'BOOTBOX', 'cat', '/host-name']), Path('/etc/hostname').read_text())
    environment = cmd(['podman', 'exec', 'BOOTBOX', 'env']).splitlines()
    assert_in('BOOT_FILE=from-file', environment)
    assert_in('BOOT_OVERRIDE=explicit', environment)
    assert_in(' /scratch tmpfs ', cmd(['podman', 'exec', 'BOOTBOX', 'cat', '/proc/mounts']))
    cmd(['podman', 'exec', 'BOOTBOX', 'test', '-c', '/dev/boot-null'])


def check_container_pod(options):
    """Pod membership and its shared dual-stack namespace survive reboot."""
    first = assert_container_running('BOOTAPP')
    second = assert_container_running('BOOTCACHE')
    pod = json.loads(cmd(['podman', 'pod', 'inspect', 'BOOTPOD']))[0]
    assert_equal(first['Pod'], pod['Id'])
    assert_equal(second['Pod'], pod['Id'])
    assert_equal(cmd(['podman', 'exec', 'BOOTAPP', 'hostname']).strip(), 'boot-pod')
    infra = json.loads(cmd(['podman', 'inspect', pod['InfraContainerID']]))[0]
    network = infra['NetworkSettings']['Networks']['BOOTNET']
    assert_equal(network['IPAddress'], '198.18.203.20')
    assert_equal(network['GlobalIPv6Address'], '2001:db8:203::20')
    assert_link('pc-BOOTPOD-0', kind='veth', master='pn-BOOTNET')


def check_firewall_table(options):
    """The main firewall is installed before and after reboot."""
    document = json.loads(cmd(['nft', '-j', 'list', 'tables']))
    names = [item['table']['name'] for item in document['nftables'] if 'table' in item]
    assert_in('nvyr_filter', names)


def check_firewall_ipv4_rules(options):
    """Check representative matches, stateful objects and the nested jump graph."""
    assert_firewall_rule('ipv4_name_BOOTFILTER', 40, 'tcp flags')
    assert_firewall_rule('ipv4_name_BOOTFILTER', 140, 'ct original', 'proto-dst')
    assert_firewall_rule('ipv4_name_BOOTFILTER', 190, 'update @', '&')
    assert_firewall_rule('ipv4_name_BOOTFILTER', 220, 'ct count over 20')
    assert_firewall_rule('ipv4_name_BOOTFILTER', 300, 'jump ipv4_name_BOOTOUTER')
    assert_firewall_rule('ipv4_name_BOOTOUTER', 10, 'jump ipv4_name_BOOTINNER')
    assert_firewall_rule('ipv4_name_BOOTINNER', 10, 'vmap @ipv4_map_BOOTMAP', '@ipv4_match_group_BOOTMATCH')
    assert_firewall_rule_absent('ipv4_name_BOOTFILTER', 310)


def check_firewall_ipv6_rules(options):
    """IPv6 expressions must survive alongside independent IPv4 state."""
    assert_firewall_rule('ipv6_name_BOOTFILTER', 40, 'tcp flags')
    assert_firewall_rule('ipv6_name_BOOTFILTER', 140, 'ct original', 'proto-dst')
    assert_firewall_rule('ipv6_name_BOOTFILTER', 190, 'update @', '&')
    assert_firewall_rule('ipv6_name_BOOTFILTER', 220, 'ct count over 20')
    assert_firewall_rule('ipv6_name_BOOTFILTER', 300, 'jump ipv6_name_BOOTOUTER')
    assert_firewall_rule('ipv6_name_BOOTOUTER', 10, 'jump ipv6_name_BOOTINNER')
    assert_firewall_rule('ipv6_name_BOOTINNER', 10, 'vmap @ipv6_map_BOOTMAP', '@ipv6_match_group_BOOTMATCH')
    assert_firewall_rule_absent('ipv6_name_BOOTFILTER', 310)


def check_firewall_ipv4_dynamic(options):
    """Dynamic set definitions and packet-path update consumers are rebuilt."""
    assert_firewall_object('set', 'ipv4_address_group_BOOTLEARN', 'dynamic', 'timeout 10m', 'size 1024')
    assert_firewall_rule('ipv4_name_BOOTFILTER', 260, 'update @ipv4_address_group_BOOTLEARN', 'timeout 5m')
    assert_firewall_rule('ipv4_name_BOOTFILTER', 270, 'update @ipv4_match_group_BOOTDYNAMIC')


def check_firewall_ipv6_dynamic(options):
    """Dynamic IPv6 tuple learners retain the declared fields and lifetime."""
    assert_firewall_object('set', 'ipv6_address_group_BOOTLEARN', 'dynamic', 'timeout 10m', 'size 1024')
    assert_firewall_rule('ipv6_name_BOOTFILTER', 260, 'update @ipv6_address_group_BOOTLEARN', 'timeout 5m')
    assert_firewall_rule('ipv6_name_BOOTFILTER', 270, 'update @ipv6_match_group_BOOTDYNAMIC')


def check_firewall_zones_ipv4(options):
    """Zone dispatch retains comments, policies and both INPUT interface identities."""
    assert_firewall_object('map', 'ipv4_zone_forward', 'BOOTUSERS to BOOTWAN', 'jump ipv4_name_BOOTPASS', 'counter')
    assert_firewall_object('chain', 'ipv4_input', 'sdifname vmap', 'iifname vmap')
    assert_firewall_object('chain', 'ipv4_output', 'oifkind "vrf"', 'vmap @ipv4_zone_output')
    assert_firewall_rule('ipv4_name_BOOTINPUT', 10, 'sdifname')


def check_firewall_zones_ipv6(options):
    """IPv6 zone dispatch and the preliminary VRF output pass remain separate."""
    assert_firewall_object('map', 'ipv6_zone_forward', 'BOOTUSERS to BOOTWAN', 'jump ipv6_name_BOOTPASS', 'counter')
    assert_firewall_object('chain', 'ipv6_input', 'sdifname vmap', 'iifname vmap')
    assert_firewall_object('chain', 'ipv6_output', 'oifkind "vrf"', 'vmap @ipv6_zone_output')


def check_firewall_raw(options):
    """All four raw hooks have native notrack statements after reboot."""
    assert_firewall_rule('ipv4_prerouting', 41990, 'notrack')
    assert_firewall_rule('ipv6_prerouting', 41990, 'notrack')
    assert_firewall_rule('ipv4_output_raw', 41990, 'notrack')
    assert_firewall_rule('ipv6_output_raw', 41990, 'notrack')


def check_firewall_named_state(options):
    """Shared counters, quotas and limits must exist as named native objects."""
    assert_firewall_object('counter', 'counter_group_BOOTTOTAL')
    assert_firewall_object('quota', 'quota_group_BOOTQUOTA', '1 mbytes', absent=('over',))
    assert_firewall_object('limit', 'ipv4_limit_group_BOOTLIMIT', '10/second')
    assert_firewall_object('limit', 'ipv6_limit_group_BOOTLIMIT', '10/second')
    assert_equal(Path('/proc/sys/net/netfilter/nf_conntrack_acct').read_text().strip(), '1')


def check_port_mirroring(options):
    assert_operational_output('show firewall port-mirroring interface dum998 ingress', 'Unbound: span-late')
    assert_operational_output('show firewall port-mirroring interface dum998 egress', 'dup erspan BOOT', 'Installed')


def check_firewall_flowtable(options):
    """Global enrollment remains ahead of state-policy acceptance and has its counter."""
    assert_firewall_object('flowtable', 'flowtable_BOOTFAST', r'veth995\*', r'veth997\*', 'counter')
    text = assert_firewall_object('chain', 'forward', 'flow add @flowtable_BOOTFAST counter')
    assert text.index('flow add') < text.index('ct state vmap')

    # Prefix hooks must attach to recreated devices, not merely survive in the definition.
    first = cmd(['nft', 'list', 'hooks', 'netdev', 'device', 'veth995'])
    second = cmd(['nft', 'list', 'hooks', 'netdev', 'device', 'veth997'])
    assert_equal(first.count('flowtable inet nvyr_filter flowtable_BOOTFAST'), 1)
    assert_equal(second.count('flowtable inet nvyr_filter flowtable_BOOTFAST'), 1)


def check_firewall_imports(options):
    """Literal lists and positional CSV membership restore with provenance after boot."""
    assert_firewall_object('set', 'ipv4_address_group_BOOTFEED', '198.18.205.10', 'LOCAL')
    assert_firewall_object('set', 'ipv6_address_group_BOOTFEED', '2001:db8:205::', 'LOCAL')
    assert_firewall_object('map', 'ipv4_map_BOOTFEED', '59410', 'drop', 'LOCAL')


def check_firewall_ipv4_inclusions(options):
    """Nested address inclusions recover IPv4 members from every level."""
    # Auto-merge joins these adjacent /24s into one inclusive interval.
    assert_firewall_object('set', 'ipv4_address_group_BOOTADDR', '198.18.195.0-198.18.196.255')


def check_firewall_ipv6_inclusions(options):
    """Nested address inclusions recover IPv6 members independently."""
    assert_firewall_object('set', 'ipv6_address_group_BOOTADDR', '2001:db8:195::/64', '2001:db8:196::/64')


def check_firewall_singleton_inclusions(options):
    """Interface prefixes, ports and MAC addresses are flattened into consumer sets."""
    assert_firewall_object('set', 'interface_group_BOOTIF', r'dum995\*', r'dum997\*')
    assert_firewall_object('set', 'port_group_BOOTPORT', '8443')
    assert_firewall_object('set', 'mac_group_BOOTMAC', '02:00:00:19:95:02')


def check_firewall_ipv4_prefixes(options):
    """Rule and zone prefixes stay native selectors rather than boot-time expansions."""
    assert_firewall_rule('ipv4_forward', 41990, r'iifname "dum995\*"')
    assert_firewall_object('map', 'ipv4_zone_forward', r'veth995\*', r'veth997\*')


def check_firewall_ipv6_prefixes(options):
    """IPv6 dispatch restores the same prefix semantics with independent policies."""
    assert_firewall_rule('ipv6_forward', 41990, r'iifname "dum995\*"')
    assert_firewall_object('map', 'ipv6_zone_forward', r'veth995\*', r'veth997\*')


def check_logging_service(options):
    """Generate a fresh service record so an old log cannot conceal a dead collector."""
    marker = 'nvyr-acceptance-' + str(uuid.uuid4())
    cmd(['logger', '-t', 'bgpd', '-p', 'daemon.debug', marker])
    assert_log_output('bgp', expected=(marker,))
    rotation = Path('/run/nvyr-logging/logrotate.conf').read_text()
    assert_in('size 64M', rotation)
    assert_in('rotate 3', rotation)


def check_service_vrf(options):
    """Reach a namespace-only SSH address through the default namespace's static route."""
    route, = json.loads(cmd(['ip', '-j', 'route', 'get', '198.18.223.9']))
    assert_equal((route['gateway'], route['dev']), ('198.18.223.2', 'veth970'))
    assert_in('ssh-ed25519', cmd(['ssh-keyscan', '-T', '5', '-t', 'ed25519', '198.18.223.9']))
    with service_vrf.enter('BOOTSVC'):
        before = firewall_rule_packets('ipv4_input', 30)
    status, output = rc_cmd(['ping', '-n', '-c', '1', '-W', '1', '198.18.223.9'])
    assert_equal(status, 1, msg=output)
    with service_vrf.enter('BOOTSVC'):
        assert_equal(firewall_rule_packets('ipv4_input', 30), before + 1)


def check_remote_syslog(options):
    """Receive native and rootless-container logs across the routed namespace boundary."""
    marker = 'nvyr-acceptance-' + uuid.uuid4().hex
    owner = container_accounts.identify('nvyr-boot-apps')
    with service_vrf.enter('BOOTSVC'):
        collector = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with collector:
        collector.bind(('198.18.223.9', 51970))
        cmd(['logger', '-t', 'bgpd', '-p', 'daemon.notice', marker])
        cmd(owner.command(['podman', 'exec', 'BOOTUSER', 'sh', '-c', 'echo "$1" > /proc/1/fd/1', 'sh', marker]))
        missing = {b' bgpd - bgp - ', b'nvyr-boot-apps/BOOTUSER:'}
        deadline = time.monotonic() + 10
        while missing and time.monotonic() < deadline:
            collector.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                message, sender = collector.recvfrom(65535)
            except TimeoutError:
                break
            if marker.encode() in message:
                assert_equal(sender[0], '198.18.223.1')
                missing = {source for source in missing if source not in message}
        assert not missing, f'Remote collector did not receive {marker} for {missing}'


def check_logging_container(options):
    """Container stdout reaches its file-backed operational log after each boot."""
    marker = 'nvyr-container-acceptance-' + str(uuid.uuid4())
    cmd(['podman', 'exec', 'BOOTBOX', 'sh', '-c', 'echo "$1" > /proc/1/fd/1', 'sh', marker])
    assert_log_output('container', '--name', 'BOOTBOX', expected=(marker,))


def check_logging_conntrack(options):
    """Connection events and accounting survive the same acceptance reboot."""
    from smoketests.logging_support import check_connection_events
    check_connection_events('ipv4')
    check_connection_events('ipv6')


def check_logging_ipv4_packets(options):
    """A new IPv4 packet must reach its NFLOG file and scoped operational view."""
    path = logging_runtime.group_path('normal:BOOTLOG4')
    offset = path.stat().st_size if path.exists() else 0
    assert_equal(send_firewall_udp(1), 1)
    prefix = '[ipv4-OUT-filter-41980-A]'
    wait_for(lambda: path.read_bytes()[offset:] if path.exists() else b'',
             lambda data: prefix.encode() in data, description='fresh IPv4 NFLOG record')
    assert_log_output('firewall', '--family', 'ipv4', '--hook', 'output', '--stage', 'filter',
                      '--rule', '41980', expected=(prefix,), absent=('[ipv6-',))


def check_logging_ipv6_packets(options):
    """A new IPv6 packet must reach its separate NFLOG file after the reboot too."""
    path = logging_runtime.group_path('normal:BOOTLOG6')
    offset = path.stat().st_size if path.exists() else 0
    assert_equal(send_firewall_udp(1, family='ipv6'), 1)
    prefix = '[ipv6-OUT-filter-41980-A]'
    wait_for(lambda: path.read_bytes()[offset:] if path.exists() else b'',
             lambda data: prefix.encode() in data, description='fresh IPv6 NFLOG record')
    assert_log_output('firewall', '--family', 'ipv6', '--hook', 'output', '--stage', 'filter',
                      '--rule', '41980', expected=(prefix,), absent=('[ipv4-',))


def check_nat(options):
    """NAT rules and their map provider must be present in the same recovered table."""
    assert_firewall_object('map', 'ipv4_map_BOOTNAT', '198.18.195.10', '8080')
    assert_firewall_rule('ipv4_nat_prerouting', 41990, 'dnat ip to', '@ipv4_map_BOOTNAT')
    assert_firewall_rule('ipv4_nat_postrouting', 41990, 'masquerade')
    assert_firewall_object('map', 'ipv6_map_BOOTNAT', '2001:db8:195::10', '8080')
    assert_firewall_rule('ipv6_nat_prerouting', 41990, 'dnat ip6 to', '@ipv6_map_BOOTNAT')
    assert_firewall_rule('ipv6_nat_postrouting', 41990, 'masquerade')
    assert_firewall_object('map', 'cgnat_allocation_41991', '100.127.255.1', '203.0.113.240', '4096-4607')
    assert_firewall_rule('ipv4_cgnat', 41991, 'ct zone 0', 'snat ip to ip saddr map @cgnat_allocation_41991')


def check_firewall_ipv4_learning_packets(options):
    """Exercise a real packet-path update and inspect the learned IPv4 member."""
    assert_equal(send_firewall_udp(1), 1)
    assert_firewall_object('set', 'ipv4_address_group_BOOTLEARN', '127.0.0.2')


def check_firewall_ipv6_learning_packets(options):
    """IPv6 learning and delivery must work independently after a cold start."""
    assert_equal(send_firewall_udp(1, family='ipv6'), 1)
    assert_firewall_object('set', 'ipv6_address_group_BOOTLEARN', '::1')


def check_complete_rule_inventory(options):
    """Require every configured active rule and every provider, not only sampled assertions."""
    document = json.loads(cmd(['nft', '-j', 'list', 'table', 'inet', 'nvyr_filter']))
    rules = {}
    objects = set()
    for entry in document['nftables']:
        for kind, value in entry.items():
            if kind == 'rule':
                rules.setdefault(value['chain'], []).append(value.get('comment', '').split('|', 1)[0])
            elif kind not in ('metainfo', 'table'):
                objects.add((kind, value['name']))

    with ConfigurationSession() as config:
        firewall = config.get_config()['firewall']
    for family in ('inet', 'ipv4', 'ipv6'):
        for name, chain in firewall.get(family, {}).get('name', {}).items():
            expected = [str(number) for number, rule in chain.get('rule', {}).items() if 'disable' not in rule]
            installed = [number for number in rules.get(f'{family}_name_{name}', []) if number != 'default']
            assert_equal(installed, sorted(expected, key=int), msg=f'{family} {name}: rule order/inventory')
        for kind in ('address-group', 'match-group', 'icmp-group', 'map'):
            for name in firewall['group'].get(kind, {}).get(family, {}):
                native_name = f'{family}_{kind.replace("-", "_")}_{name}'
                assert_in(('map' if kind == 'map' else 'set', native_name), objects)
    for kind in ('interface-group', 'mac-group', 'port-group'):
        for name in firewall['group'].get(kind, {}):
            assert_in(('set', f'{kind.replace("-", "_")}_{name}'), objects)


def check_ospf_ipv4(options):
    """Both instances must recover authenticated adjacency and OSPF-only routes."""
    for scope, peer in (('', '198.18.192.1'), (' vrf BOOTLEFT', '198.18.192.2')):
        wait_for(lambda: cmd(['vtysh', '-c', f'show ip ospf{scope} neighbor']),
                 lambda output: peer in output and 'Full' in output,
                 description=f'OSPFv2{scope} acceptance adjacency', timeout=20)
        assert_operational_output(f'show ip ospf{scope} neighbor', peer)

    assert_kernel_route('198.18.196.0/24', 'proto ospf', 'dev veth997')
    assert_kernel_route('198.18.207.1/32', 'proto ospf', 'dev veth995', vrf='BOOTLEFT')
    cmd(['ping', '-4', '-I', '198.18.207.1', '-c', '1', '-W', '3', '198.18.196.1'])
    cmd(['ip', 'vrf', 'exec', 'BOOTLEFT', 'ping', '-4', '-I', '198.18.196.1',
         '-c', '1', '-W', '3', '198.18.207.1'])


def check_ospf_ipv6(options):
    """IPv6 must recover in the main table and the VRF independently of BGP."""
    for scope, peer in (('', '198.18.192.1'), (' vrf BOOTLEFT', '198.18.192.2')):
        wait_for(lambda: cmd(['vtysh', '-c', f'show ipv6 ospf6{scope} neighbor']),
                 lambda output: peer in output and 'Full' in output,
                 description=f'OSPFv3{scope} acceptance adjacency', timeout=20)
        assert_operational_output(f'show ipv6 ospf{scope} neighbor', peer)

    assert_kernel_route('2001:db8:196::/64', 'proto ospf', 'dev veth997')
    assert_kernel_route('2001:db8:207::1/128', 'proto ospf', 'dev veth995', vrf='BOOTLEFT')
    cmd(['ping', '-6', '-I', '2001:db8:207::1', '-c', '1', '-W', '3', '2001:db8:196::1'])
    cmd(['ip', 'vrf', 'exec', 'BOOTLEFT', 'ping', '-6', '-I', '2001:db8:196::1',
         '-c', '1', '-W', '3', '2001:db8:207::1'])


def check_pbr(options):
    def installed():
        return cmd(['ip', '-4', 'rule', 'show', 'iif', 'veth997'])

    wait_for(installed, lambda output: any('192.0.2.253' in line and 'fwmark 0xa40b' in line
                                           for line in output.splitlines()),
             description='installed BOOT-PBR routing rule')
    assert_operational_output('show pbr map BOOT-PBR detail', 'BOOT-PBR-NH')


def check_bfd(options):
    for vrf, remote, interface in [('default', '198.18.192.1', 'veth997'), ('BOOTLEFT', '198.18.192.2', 'veth995')]:
        command = f'show bfd vrf {vrf} peer {remote} interface {interface}'
        wait_for(lambda: cmd(['bfd.nvyr.op', 'show', command]), lambda output: 'Status: up' in output,
                 description=f'BFD to {remote} in {vrf}', timeout=30)
        peers = json.loads(cmd(['vtysh', '-c', f'show bfd vrf {vrf} peers json']))
        peer = next(peer for peer in peers if peer['peer'] == remote and peer.get('interface') == interface)
        assert peer['authentication']['enabled'], f'BFD authentication inactive in {vrf} for {remote}'


def check_openfabric(options):
    assert_operational_output('show openfabric summary', '49.0001.0000.0000.0986.00')
    assert_operational_output('show openfabric interface dum986', 'dum986')


def check_babel(options):
    """Restore Babel participation and the configured hello interval on the global link."""
    assert_operational_output('show babel interface dum995', 'Hello interval is 2000 ms')


def check_rip(options):
    """Global and VRF RIP/RIPng recover independent routes and forwarding after reboot."""
    for protocol, family, prefixes in (
        ('rip', 'ip', ('198.18.209.102/32', '198.18.209.101/32')),
        ('ripng', 'ipv6', ('2001:db8:209::102/128', '2001:db8:209::101/128')),
    ):
        for vrf, interface, prefix in (('default', 'veth997', prefixes[0]), ('BOOTLEFT', 'veth995', prefixes[1])):
            scope = '' if vrf == 'default' else ' vrf ' + vrf
            assert_kernel_route(prefix, 'dev ' + interface, vrf=vrf)
            assert_operational_output(f'show {family} {protocol}{scope}', prefix)
            assert_operational_output(f'show {family} {protocol}{scope} status', 'Routing Protocol')
            command = ['ping', '-c', '1', '-W', '3', prefix.split('/')[0]]
            cmd(command if vrf == 'default' else ['ip', 'vrf', 'exec', vrf, *command])


def check_isis(options):
    """Global and VRF IS-IS restore dual-stack routes and forwarding after reboot."""
    for vrf, interface, number in [('default', 'veth997', 102), ('BOOTLEFT', 'veth995', 101)]:
        for family, prefix in [('ip', f'198.18.211.{number}/32'), ('ipv6', f'2001:db8:211::{number}/128')]:
            assert_kernel_route(prefix, 'dev ' + interface, vrf=vrf)
            scope = '' if vrf == 'default' else ' vrf ' + vrf
            assert_operational_output(f'show {family} route{scope} isis', prefix)
            command = ['ping', '-c', '1', '-W', '3', prefix.split('/')[0]]
            cmd(command if vrf == 'default' else ['ip', 'vrf', 'exec', vrf, *command])
        assert_operational_output(f'show isis vrf {vrf} summary', 'Area nvyr')
        assert_operational_output(f'show isis vrf {vrf} neighbor', 'Up')


def check_dns_forwarding(options):
    """Read native listeners/configuration and resolve local names after boot."""
    import dns.message
    import dns.query
    from nvyr.helpers import dns_forwarding

    for vrf in ('default', 'BOOTLEFT'):
        directory = dns_forwarding.ROOT / dns_forwarding.instance_id(vrf)
        cmd(['unbound-checkconf', str(directory / 'unbound.conf')])
        status = json.loads(cmd(['dns_forwarding.nvyr.op', 'show', 'status', '--vrf', vrf, '--raw']))
        assert_equal(status['State'], 'Running')
        assert_in('boot-host.example.test.', cmd(['dns_forwarding.nvyr.op', 'show', 'local-data', '--vrf', vrf]))
    for address, kind, expected in [('127.0.0.1', 'A', '192.0.2.42'), ('::1', 'AAAA', '2001:db8::42')]:
        answer = dns.query.udp(dns.message.make_query('boot-host.example.test', kind), address, port=1053, timeout=3)
        assert_equal(answer.answer[0][0].address, expected)


def check_vrrp(options):
    from nvyr.helpers import vrrp

    wait_for(vrrp.snapshot, lambda records: records.get('BOOTGW', {}).get('state') == 2,
             description='VRRP election after configuration replay', timeout=15)
    assert_in('198.18.194.254', cmd(['ip', '-4', 'address', 'show', 'dev', 'veth995']))
    assert_operational_output('show vrrp group BOOTGW', 'Active', 'BOOTLEFT', '198.18.194.254')


def check_lldp(options):
    from nvyr.helpers import lldp

    document = lldp.control('show', 'interfaces', 'details', raw=True)
    ports = {port['name']: port for group in document['lldp'] for port in group.get('interface', ())}
    assert_not_in('veth997', ports)
    port = ports['veth995']
    assert_equal(port['port'][0]['id'][0]['value'], 'boot-uplink')
    assert_equal(port['port'][0]['descr'][0]['value'], 'Acceptance uplink')
    assert_equal(port['chassis'][0]['name'][0]['value'], 'boot-lldp')
    assert_in('veth995', cmd(['lldp.nvyr.op', 'show', 'interfaces']))


def check_static_neighbors(options):
    for interface, mac, address4, address6, description in (
        ('veth995', '02:00:00:19:97:01', '198.18.192.2', '2001:db8:192::2', 'Default instance peer'),
        ('veth997', '02:00:00:19:95:01', '198.18.192.1', '2001:db8:192::1', 'VRF peer'),
    ):
        # Routing-daemon startup can replace a neighbor while netlinkd reconciles
        # it. Require the configured permanent state before checking its contents.
        records = wait_for(
            lambda: {entry['dst']: entry for entry in
                     json.loads(cmd(['ip', '-j', 'neighbor', 'show', 'dev', interface]))},
            lambda entries: all('PERMANENT' in entries.get(address, {}).get('state', ())
                                for address in (address4, address6)),
            description=f'permanent configured neighbors on {interface}', timeout=10,
        )
        for address in (address4, address6):
            assert_equal(records[address]['lladdr'], mac)
            assert_in('PERMANENT', records[address]['state'])
        assert_in(description, cmd(['neighbors.nvyr.op', 'show', f'show arp interface {interface}']))


def check_bgp_labeled_unicast(options):
    native = cmd(['vtysh', '-c', 'show running-config no-header'])
    assert_in('bgp labeled-unicast explicit-null', native)
    for family in ('ipv4', 'ipv6'):
        block = native.split(' address-family ' + family + ' labeled-unicast\n', 1)[1].split(' exit-address-family', 1)[0]
        for line in ('neighbor BOOTLU activate', 'neighbor BOOTLU next-hop-self force',
                     'neighbor BOOTLU addpath-rx-paths-limit 4', 'maximum-paths 4', 'maximum-paths ibgp 2'):
            assert_in(line, block)
        assert_in('198.18.192.3', cmd(['bgp.nvyr.op', 'show', f'show bgp {family} labeled-unicast summary']))
    assert_not_in('neighbor 198.18.192.3 addpath-rx-paths-limit 0', native)


def check_evpn(options):
    """Both VNIs must return on the external device after configuration replay."""
    from nvyr.helpers import vxlan

    child = assert_link('macvlan992', kind='macvlan', master='BOOTVPN', mac='02:00:00:00:10:92', up=True)
    assert_equal(child['link'], 'br992.10')
    assert_equal(child['linkinfo']['info_data']['mode'], 'private')
    assert_link_addresses('macvlan992', '198.18.213.2/32')

    assert_equal(vxlan.mappings('vxlan992'), {10: 10010, 4000: 50000})
    for vni, kind in [(10010, 'L2'), (50000, 'L3')]:
        def read_vni():
            return json.loads(cmd(['vtysh', '-c', f'show evpn vni {vni} json']))

        state = wait_for(read_vni, lambda row: row.get('type') == kind,
                         description=f'Zebra {kind}VNI {vni}')
        field = 'vxlanInterface' if kind == 'L2' else 'vxlanIntf'
        assert_equal(state[field], 'vxlan992')
        assert_equal(state['tenantVrf'], 'BOOTVPN')


def check_bgp_vpn(options):
    native = cmd(['vtysh', '-c', 'show running-config no-header'])
    for line in ('rd vpn export 65095:88', 'label vpn export auto',
                 'route-map vpn export BOOTVPNOUT', 'route-map vpn import BOOTVPNIN',
                 'rt vpn import 65097:88', 'match extcommunity BOOTRT', 'set extcommunity rt 65097:88'):
        assert_in(line, native)
    for family, prefix in (('ipv4', '198.18.208.0/24'), ('ipv6', '2001:db8:208::/64')):
        assert_bgp_path('BOOTVPN', family, prefix)
        assert_in(prefix, cmd(['bgp.nvyr.op', 'show', f'show bgp {family} vpn rd 65095:88']))
        assert_in('198.18.192.3', cmd(['bgp.nvyr.op', 'show', f'show bgp {family} vpn summary']))


def check_mpls_ldp(options):
    assert_equal(Path('/proc/sys/net/mpls/platform_labels').read_text().strip(), '1048575')
    assert_equal(Path('/proc/sys/net/mpls/default_ttl').read_text().strip(), '96')
    assert_equal(Path('/proc/sys/net/mpls/ip_ttl_propagate').read_text().strip(), '1')
    native = cmd(['vtysh', '-c', 'show running-config no-header'])
    for line in ('mpls label dynamic-block 100000 1048574', 'mpls fec nexthop-resolution',
                 'mpls lsp 16011 198.18.195.2 implicit-null',
                 'ip route 198.19.245.1/32 198.18.195.2 label 18000/18001',
                 'ipv6 route 2001:db8:245::1/128 2001:db8:195::2 label 18000/18002'):
        assert_in(line, native)
    allocation = json.loads(cmd(['mpls.nvyr.op', 'show', 'show debugging label-table json']))
    assert_equal(allocation['dynamicBlock'], {'lowerBound': 100000, 'upperBound': 1048574})
    assert any(chunk['protocol'] == 'ldp' for chunk in allocation['chunks'])
    for chunk in allocation['chunks']:
        if chunk['dynamic']:
            assert 100000 <= chunk['start'] <= chunk['end'] <= 1048574, chunk
    assert_equal(Path('/proc/sys/net/mpls/conf/veth997/input').read_text().strip(), '1')
    lines = {' '.join(line.split()) for line in cmd(['vtysh', '-c', 'show running-config no-header']).splitlines()}
    for command in ('mpls ldp', 'discovery hello interval 2', 'discovery hello holdtime 10',
                    'discovery transport-address 198.18.192.2',
                    'discovery transport-address 2001:db8:192::2',
                    'label local allocate host-routes', 'label local advertise explicit-null',
                    'mpls ldp-sync holddown 2', 'ip ospf mpls ldp-sync holddown 1',
                    'isis mpls ldp-sync holddown 1'):
        assert_in(command, lines)
    for family in ('ipv4', 'ipv6'):
        assert_in('veth997', cmd(['mpls.nvyr.op', 'show', f'show mpls ldp {family} interface']))


def check_macsec(options):
    """A newly booted pair must negotiate fresh associations and carry tenant traffic."""
    for name, window in [('macsec973', 64), ('macsec974', 0)]:
        def secured():
            return json.loads(cmd(['ip', '-j', 'macsec', 'show', name]))[0]

        channel = wait_for(secured, lambda row: any(sa['active'] for sa in row['sa_list']),
                           description=f'{name} active transmit association', timeout=30)
        assert_equal(channel['encrypt'], True)
        assert_equal(channel['replay'], True)
        assert_equal(channel['window'], window)
    cmd(['ping', '-I', 'macsec973', '-n', '-c', '2', '-w', '5', '198.18.214.2'])
    assert_operational_output('show macsec macsec973 detail', 'Secured', 'Yes', '0973', 'GCM-AES-128')


def check_ipsec(options):
    """An offline on-demand peer has a loaded connection and a kernel acquisition policy."""
    assert_link_addresses('BOOTRIGHT', '192.0.2.228/32')
    assert_link('ipsec972', kind='xfrm', up=True)
    link, = json.loads(cmd(['ip', '-j', '-d', 'link', 'show', 'dev', 'ipsec972']))
    assert_equal(link['link'], 'BOOTRIGHT')
    assert_equal(Path('/proc/sys/net/ipv4/udp_l3mdev_accept').read_text().strip(), '1')
    assert_operational_output('show vpn ipsec peers BOOTIKE', 'BOOTIKE@LAN')
    assert_operational_output('show vpn ipsec policies interface ipsec972', 'dir out', 'if_id 0x3cc')


def check_qat(options):
    """An enabled accelerator is ready on supported hardware and optional elsewhere."""
    devices = qat.devices()
    if devices:
        assert_operational_output('show system acceleration qat', 'Configured: enabled', 'Ready')
    else:
        assert_operational_output('show system acceleration qat', 'Configured: enabled', 'No QAT devices detected')


def check_wireguard(options):
    """Replayed keys establish dual-stack tunnels with inner traffic in a VRF."""
    from nvyr.helpers import wireguard

    assert_link('wg995', kind='wireguard', mtu=1380, up=True)
    assert_link('wg996', kind='wireguard', master='BOOTLEFT', mtu=1380, up=True)
    for family, address in (('-4', '198.18.212.2'), ('-6', '2001:db8:212::2')):
        cmd(['ping', family, '-n', '-c', '2', '-W', '3', address])
    for name, port in (('wg995', 51995), ('wg996', 51996)):
        native = wireguard.state(name)
        assert_equal(native['listen-port'], port)
        peer = next(iter(native['peers'].values()))
        assert peer['handshake'] > 0 and peer['sent'] > 0 and peer['received'] > 0
        assert peer['preshared']
    assert_equal(wireguard.state('wg995')['firewall-mark'], '0x4004')
    assert_operational_output('show wireguard wg995 peer boot detail', 'Allowed IPs', '198.18.212.2/32')


def check_tunnel_forwarding(options):
    """Prove both tunnel endpoints forward across the VRF underlay after replay."""
    for left, right, kind, destination in [('tun975', 'tun976', 'gre', '198.18.215.2'),
                                           ('tun977', 'tun978', 'ipip', '198.18.216.2')]:
        assert_link(left, kind=kind, master='BOOTRIGHT', up=True)
        assert_link(right, kind=kind, master='BOOTLEFT', up=True)
        cmd(['ip', 'vrf', 'exec', 'BOOTRIGHT', 'ping', '-I', left, '-c', '2', '-W', '2', destination])


def check_geneve(options):
    assert_link('geneve975', kind='geneve', master='BOOTRIGHT', up=True)
    device, = json.loads(cmd(['geneve.nvyr.op', 'show', '--interface', 'geneve975', '--raw']))
    settings = device['options']
    assert_equal((settings['REMOTE'], settings['ID'], settings['PORT'], settings['PORT_RANGE']),
                 ('198.18.192.1', 1975, 6081, [39000, 39031]))


def check_qos(options):
    """Check installed queues and both ingress actions on each side of the reboot."""
    def statistics(kind, name):
        result = cmd(['qos.nvyr.op', 'show', kind, '--interface', name, '--raw'])
        return json.loads(result)[name]['statistics']

    assert_link('ifb975', kind='ifb', up=True)
    assert_equal(statistics('cake', 'ifb975')[0]['options']['bandwidth'], 1250000)
    assert_equal(statistics('policer', 'dum994')['control_action']['type'], 'drop')
    assert_equal([row['rate'] for row in statistics('shaper', 'dum994')], [2500000, 2500000])

    filters = json.loads(cmd(['tc', '-j', 'filter', 'show', 'dev', 'dum992', 'ingress']))
    actions = [action for row in filters for action in row.get('options', {}).get('actions', ())]
    assert_equal([action['kind'] for action in actions], ['ctinfo', 'mirred'])
    assert_equal((actions[1]['mirred_action'], actions[1]['to_dev']), ('redirect', 'ifb975'))


CHECKS = (
    check_qos, check_geneve, check_tunnel_forwarding,
    check_macsec,
    check_ipsec,
    check_evpn,
    check_wireguard,
    check_bgp_vpn,
    check_mpls_ldp,
    check_bgp_labeled_unicast,
    check_static_neighbors,
    check_lldp,
    check_vrrp,
    check_kernel_release, check_operational_inventory,
    check_system_hostname, check_static_host_mapping, check_system_timezone, check_system_tasks, check_rootless_network,
    check_qat, check_cpu_policy, check_vrfs,
    check_dns_forwarding,
    check_ethernet, check_ethernet_ipv4, check_ethernet_ipv6, check_vlans,
    check_vlan_ipv4_traffic, check_vlan_ipv6_traffic,
    check_loopback_ipv4, check_loopback_ipv6, check_dummy_and_disabled, check_veth_pair,
    check_bond, check_bridge, check_bridge_ports, check_bridge_multicast,
    check_static_ipv4, check_static_ipv6, check_multipath_ipv4, check_multipath_ipv6,
    check_vrf_static_ipv4, check_vrf_static_ipv6, check_routing_policies,
    check_bgp_ipv4_session, check_bgp_ipv6_session, check_bgp_ipv4_policy_result, check_bgp_ipv6_policy_result,
    check_bgp_unicast_options, check_ospf_ipv4, check_ospf_ipv6, check_rip, check_isis, check_babel, check_bfd, check_pbr, check_openfabric,
    check_dhcp4_server, check_dhcp6_server, check_vrf_dhcp4_server, check_vrf_dhcp6_server,
    check_dhcp_hostfile_hook, check_dhcp_ha, check_dhcp_client_lease, check_dhcpv6_delegation,
    check_container_workload, check_container_network_ipv4,
    check_container_network_ipv6, check_container_persistence, check_container_pod,
    check_container_routes, check_container_direct_networks, check_container_dependency,
    check_firewall_table, check_bridge_firewall_packets,
    check_firewall_ipv4_rules, check_firewall_ipv6_rules, check_firewall_ipv4_dynamic,
    check_firewall_ipv6_dynamic, check_firewall_zones_ipv4, check_firewall_zones_ipv6,
    check_firewall_raw, check_firewall_named_state, check_firewall_flowtable, check_port_mirroring, check_nat,
    check_firewall_ipv4_learning_packets, check_firewall_ipv6_learning_packets,
    check_firewall_imports, check_firewall_ipv4_inclusions, check_firewall_ipv6_inclusions, check_firewall_singleton_inclusions,
    check_firewall_ipv4_prefixes, check_firewall_ipv6_prefixes,
    check_service_vrf, check_remote_syslog, check_logging_service, check_logging_container, check_logging_ipv4_packets, check_logging_ipv6_packets,
    check_logging_conntrack,
    check_complete_rule_inventory,
    check_kernel_settings, check_interface_ip_options, check_vrf_conntrack, check_ntp,
    check_firewall_inet, check_firewall_ingress_ipv4, check_firewall_ingress_ipv6,
    check_firewall_source_validation_ipv4, check_firewall_source_validation_ipv6,
    check_firewall_timeout_policies, check_firewall_helpers,
    check_firewall_modifications_ipv4, check_firewall_modifications_ipv6, check_firewall_map_defaults,
)
