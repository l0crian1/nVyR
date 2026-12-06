"""Site-to-site IKEv2 with independent strongSwan peers and real Linux transforms."""

from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import pytest

from functionaltests.mpls_peer import processes
from functionaltests.native_network import network_namespace
from nvyr.config_session import CommitError
from nvyr.helpers import qat
from nvyr.helpers.process import cmd, run
from smoketests.assertions import assert_link, assert_operational_output, assert_ping_reply, assert_vrf_conntrack_zone
from smoketests.support import configuration_case, wait_for


@contextmanager
def site(directory, number, mode='xfrm', certificates=None, esp='aes128gcm16', vlan_link=None,
         floating=None):
    """Give the remote daemon its own network, PID file and VICI socket."""
    port = f'ike-wan{number}'
    local = f'198.18.{number}.1'
    remote = f'198.18.{number}.2'
    prefix = 30
    if mode == 'vti6':
        local, remote, prefix = f'2001:db8:{number}::1', f'2001:db8:{number}::2', 64
    inner = f'198.19.{number}'
    name = f'SITE{number}'
    directory.mkdir()
    with ExitStack() as cleanup:
        ns = cleanup.enter_context(network_namespace())
        peer = ['ip', '-n', ns]
        flags = ['nodad'] if prefix == 64 else []
        if vlan_link:
            # nVyR owns the router-side VLAN. Attach the isolated peer to the other end.
            port, peer_parent, vlan = vlan_link
            cmd(['ip', 'link', 'add', 'link', peer_parent, 'name', 'uplink', 'netns', ns,
                 'type', 'vlan', 'id', str(vlan)])
        else:
            cmd(['ip', 'link', 'add', port, 'type', 'veth', 'peer', 'name', 'uplink', 'netns', ns])
            cleanup.callback(cmd, ['ip', 'link', 'del', port])
            cmd(['ip', 'link', 'set', port, 'up'])
            cmd(['ip', 'addr', 'add', f'{local}/{prefix}', 'dev', port, *flags])
        cmd(peer + ['link', 'set', 'lo', 'up'])
        cmd(peer + ['link', 'set', 'uplink', 'up'])
        cmd(peer + ['addr', 'add', f'{remote}/{prefix}', 'dev', 'uplink', *flags])
        if floating:
            cmd(peer + ['route', 'add', floating + '/32', 'via', local, 'dev', 'uplink'])
            local = floating
        if mode == 'policy':
            local_ts, remote_ts = '198.19.227.0/30', '198.19.226.0/30'
            if_ids = ''
        else:
            cmd(peer + ['link', 'add', 'secure', 'type', 'xfrm', 'if_id', str(number)])
            cmd(peer + ['link', 'set', 'secure', 'up'])
            cmd(peer + ['addr', 'add', inner + '.2/30', 'dev', 'secure'])
            cmd(peer + ['addr', 'add', f'2001:db8:abcd:{number}::2/64', 'dev', 'secure', 'nodad'])
            local_ts = remote_ts = '0.0.0.0/0, ::/0'
            if_ids = f'if_id_in = {number}\n if_id_out = {number}'
        local_auth = remote_auth = 'auth = psk'
        secret = f'secrets {{\n ike-site {{\n secret = "test-key-{number}"\n }}\n}}'
        if certificates:
            local_auth = 'auth = pubkey\n certs = peer.pem'
            remote_auth = 'auth = pubkey\n cacerts = ca.pem'
            secret = ''
            for kind, filename in [('private', 'peer.key'), ('x509', 'peer.pem'), ('x509ca', 'ca.pem')]:
                (directory / kind).mkdir()
                (directory / kind / filename).write_bytes((certificates / filename).read_bytes())
        settings = directory / 'swanctl.conf'
        settings.write_text(f"""connections {{
 branch {{
  version = 2
  local_addrs = {remote}
  remote_addrs = {local}
  proposals = aes128gcm16-prfsha256-ecp256
  local {{
   {local_auth}
   id = @branch{number}.test
  }}
  remote {{
   {remote_auth}
   id = @head{number}.test
  }}
  children {{
   branch-lan {{
    esp_proposals = {esp}
    local_ts = {local_ts}
    remote_ts = {remote_ts}
    {if_ids}
   }}
  }}
 }}
}}
{secret}
""")
        unit = ns + '-charon'
        cmd(['systemd-run', '--quiet', '--collect', '--service-type=exec', '--unit', unit,
             '-p', 'NetworkNamespacePath=/run/netns/' + ns, '-p', 'TemporaryFileSystem=/run',
             '/usr/sbin/charon-systemd'])
        cleanup.callback(cmd, ['systemctl', 'stop', unit])
        pid = cmd(['systemctl', 'show', '-p', 'MainPID', '--value', unit]).strip()
        wait_for(lambda: Path(f'/proc/{pid}/root/run/charon.vici').is_socket(), bool,
                 description='remote VICI socket', timeout=10)
        control = ['nsenter', '-t', pid, '-m', '-n', 'env', f'SWANCTL_DIR={directory}', 'swanctl']
        cmd(control + ['--load-all', '--file', str(settings), '--noprompt'])
        yield dict(number=number, name=name, local=local, remote=remote, inner=inner, ns=ns, port=port,
                   mode=mode, control=control)


def configure(config, site, certificates=False):
    n, mode = site['number'], site['mode']
    config.set('set vpn ipsec ike-profile TEST proposal 1 encryption aes128gcm16 prf prfsha256 dh-group ecp256')
    config.set('set vpn ipsec esp-profile TEST proposal 1 encryption aes128gcm16')
    p = 'set vpn ipsec peer ' + site['name']
    config.set(f"{p} local-address {site['local']} remote-address {site['remote']} ike-profile TEST")
    config.set(f'{p} authentication local-id @head{n}.test')
    config.set(f'{p} authentication remote-id @branch{n}.test')
    if certificates:
        for option, filename in [('local-certificate', 'head.pem'), ('private-key', 'head.key'), ('trusted-ca', 'ca.pem')]:
            config.set(f'{p} authentication certificate {option} ipsectest-{n}-{filename}')
    else:
        config.set(f'{p} authentication pre-shared-key test-key-{n}')
    child = p + ' child LAN'
    config.set(child + ' esp-profile TEST start-action on-demand')
    if mode == 'policy':
        config.set(child + ' local-prefix 198.19.226.0/30 remote-prefix 198.19.227.0/30')
        config.set(f"set protocols static route 198.19.227.0/30 next-hop {site['remote']}")
        return
    if mode == 'xfrm':
        interface = f'ipsec{n}'
        path = f'set interfaces ipsec {interface}'
        config.set(f'{path} interface-id {n}')
    else:
        interface = f'vti{n}'
        path = f'set interfaces vti {interface}'
        config.set(f"{path} source-address {site['local']} remote-address {site['remote']}")
        config.set(f'{path} key inbound {n}')
        config.set(f'{path} key outbound {n}')
    config.set(f"{path} address {site['inner']}.1/30")
    config.set(f'{path} address 2001:db8:abcd:{n}::1/64')
    config.set(f'{child} interface {interface}')


def association(name):
    return cmd(['swanctl', '--list-sas', '--ike', name]).strip()


def encrypted_ping(site, target, directory, vrf=None, *, udp=False, host=None):
    def ping():
        if host:
            probe = ['ip', 'netns', 'exec', host, 'ping', '-nc1', '-W1', target]
            wait_for(lambda: run(probe), lambda status: status == 0, description='site-to-site ping', timeout=20)
        else:
            assert_ping_reply(target, vrf=vrf, timeout=20)

    ping()
    capture = directory / 'wire.pcap'
    # Linux recirculates decrypted inbound packets on the lower interface. Capture egress on the wire.
    with subprocess.Popen(['tcpdump', '-ni', site['port'], '-Q', 'out', '-U', '--immediate-mode', '-w', str(capture)],
                          stderr=subprocess.PIPE, text=True) as sniff:
        try:
            assert 'listening on' in sniff.stderr.readline()
            ping()
        finally:
            sniff.terminate()
    reader = ['tcpdump', '-nr', str(capture)]
    # A nonzero SPI distinguishes ESP-in-UDP from IKE control traffic on port 4500.
    packet = 'udp port 4500 and udp[8:4] != 0 and udp[4:2] > 12' if udp else 'esp'
    assert subprocess.check_output(reader + [packet], stderr=subprocess.DEVNULL)
    assert not subprocess.check_output(reader + ['icmp and host ' + target], stderr=subprocess.DEVNULL)


def qat_totals():
    counters = [device.counters() for device in qat.devices()]
    readable = [pair for pair in counters if pair is not None]
    if readable:
        return sum(pair[0] for pair in readable), sum(pair[1] for pair in readable)
    return None


@pytest.mark.parametrize('digest', ['sha256', 'sha512'])
def test_qat_cbc_traffic_and_busy_deletion(config, request, tmp_path, digest):
    if not qat.devices():
        pytest.skip('requires a supported QAT accelerator')
    with ExitStack() as cleanup:
        cleanup.enter_context(configuration_case(config, request, config.get_config()))
        enabled_baseline = config.get_config()
        enabled_baseline.setdefault('system', {}).setdefault('acceleration', {})['qat'] = True
        peer = cleanup.enter_context(site(tmp_path / 'peer', 230, esp=f'aes128-{digest}'))
        configure(config, peer)
        config.set(f'set vpn ipsec esp-profile TEST proposal 1 encryption aes128 integrity {digest}')
        config.commit()
        encrypted_ping(peer, peer['inner'] + '.2', tmp_path)
        config.set('set system acceleration qat')
        config.commit()
        # Restore the tunnel first so the accelerator is idle when its baseline is restored.
        cleanup.enter_context(configuration_case(config, request, enabled_baseline))
        if not qat_totals():
            pytest.skip('kernel does not expose QAT firmware counters')

        # Rekey the existing tunnel, including when the first SA selected software.
        def installed_children():
            return set(re.findall(r'LAN: #(\d+), [^\n]*INSTALLED', association(peer['name'])))

        original = installed_children()
        assert original
        assert_operational_output('rekey vpn ipsec peer SITE230 child LAN')
        wait_for(installed_children, lambda children: children - original, description='replacement IPsec child SA')
        requests, responses = qat_totals()
        cmd(['ping', '-qnc', '12', '-i', '0.02', '-W', '1', peer['inner'] + '.2'])
        after_requests, after_responses = qat_totals()
        assert after_requests > requests
        assert after_responses > responses
        address = qat.devices()[0].address
        assert_operational_output(f'show system acceleration qat device {address} statistics', address, 'Responses')

        config.delete('delete system acceleration qat')
        with pytest.raises(CommitError, match='QAT is busy'):
            config.commit()
        config.discard()
        assert 'qat' in config.get_config()['system']['acceleration']
        assert_ping_reply(peer['inner'] + '.2')


def test_front_door_links_and_independent_vrf_listeners(config, request):
    def listeners():
        return tuple(Path(f'/proc/sys/net/ipv4/{protocol}_l3mdev_accept').read_text().strip()
                     for protocol in ('tcp', 'udp'))

    def lower(name):
        device, = json.loads(cmd(['ip', '-j', '-d', 'link', 'show', 'dev', name]))
        return device['link']

    original = config.get_config()
    with configuration_case(config, request, original):
        if 'bind-to-all' in original.get('vrf', {}):
            config.delete('delete vrf bind-to-all')
        config.set('set vrf name IKEWAN table 42229')
        config.set('set interfaces dummy dum229 vrf IKEWAN')
        config.set('set interfaces ipsec ipsec228 interface-id 228 source-vrf IKEWAN')
        config.set('set interfaces ipsec ipsec229 interface-id 229 source-interface dum229')
        config.commit()
        assert lower('ipsec228') == 'IKEWAN'
        assert lower('ipsec229') == 'dum229'
        assert listeners() == ('0', '0')

        config.set('set vrf bind-to-all udp')
        config.commit()
        assert listeners() == ('0', '1')
        config.set('set vrf bind-to-all tcp')
        config.commit()
        assert listeners() == ('1', '1')
        config.delete('delete vrf bind-to-all udp')
        config.commit()
        assert listeners() == ('1', '0')
        config.delete('delete vrf bind-to-all tcp')
        config.commit()
        assert listeners() == ('0', '0')


@pytest.mark.parametrize('floating', [False, True], ids=['uplink-address', 'floating-address'])
@pytest.mark.parametrize(('underlay', 'overlay'), [
    (None, None), ('IKEWAN', None), (None, 'IKELAN'), ('IKEWAN', 'IKELAN'), ('IKEWAN', 'IKEWAN'),
], ids=['default-default', 'wan-default', 'default-lan', 'wan-lan', 'wan-wan'])
def test_xfrm_routing_domains(config, request, tmp_path, underlay, overlay, floating):
    """Check actual ESP forwarding with independent IKE/ESP underlay and cleartext overlay."""
    with configuration_case(config, request, config.get_config()):
        config.set('set interfaces virtual-ethernet veth49228 peer-name veth49229')
        config.set('set interfaces virtual-ethernet veth49229 peer-name veth49228')
        config.set('set interfaces virtual-ethernet veth49228 vif 228 address 198.18.228.1/30')
        if underlay:
            config.set('set vrf name IKEWAN table 42229')
            config.set('set interfaces virtual-ethernet veth49228 vif 228 vrf IKEWAN')
            config.set('set vrf bind-to-all udp')
        if overlay and overlay != underlay:
            config.set('set vrf name IKELAN table 42230')
        if floating:
            if underlay:
                config.set('set vrf name IKEWAN address 192.0.2.228/32')
            else:
                config.set('set protocols local-route 192.0.2.228/32 interface lo')
        config.commit()

        with site(tmp_path / 'peer', 228, vlan_link=('veth49228.228', 'veth49229', 228),
                  floating='192.0.2.228' if floating else None) as peer:
            assert_ping_reply(peer['remote'], vrf=underlay)
            configure(config, peer)
            if underlay:
                config.set('set interfaces ipsec ipsec228 source-vrf IKEWAN')
            if overlay:
                config.set(f'set interfaces ipsec ipsec228 vrf {overlay}')
            config.set('set vpn ipsec peer SITE228 child LAN start-action initiate')
            config.commit()
            assert_link(peer['port'], master=underlay or '')
            assert_link('ipsec228', master=overlay or '')
            wait_for(lambda: association('SITE228'), lambda sa: 'INSTALLED' in sa,
                     description='IPsec child SA through the selected underlay', timeout=20)
            encrypted_ping(peer, peer['inner'] + '.2', tmp_path, vrf=overlay)
            cmd(['ip', 'netns', 'exec', peer['ns'], 'ping', '-nc1', '-W2', peer['inner'] + '.1'])
            assert_operational_output('show vpn ipsec child-sa peer SITE228', 'INSTALLED', 'SITE228@LAN')


def test_policy_between_routed_lans(config, request, tmp_path):
    with ExitStack() as cleanup:
        peer = cleanup.enter_context(site(tmp_path / 'peer', 221, 'policy'))
        hosts = []
        for prefix, router in [('198.19.226', ['ip']), ('198.19.227', ['ip', '-n', peer['ns']])]:
            host = cleanup.enter_context(network_namespace())
            hosts.append(host)
            cmd(router + ['link', 'add', 'ike-test-lan', 'type', 'veth', 'peer', 'name', 'lan0', 'netns', host])
            cleanup.callback(cmd, router + ['link', 'del', 'ike-test-lan'])
            cmd(router + ['link', 'set', 'ike-test-lan', 'up'])
            cmd(router + ['addr', 'add', prefix + '.1/30', 'dev', 'ike-test-lan'])
            cmd(['ip', '-n', host, 'link', 'set', 'lan0', 'up'])
            cmd(['ip', '-n', host, 'addr', 'add', prefix + '.2/30', 'dev', 'lan0'])
            cmd(['ip', '-n', host, 'route', 'add', 'default', 'via', prefix + '.1'])
        cmd(['ip', 'netns', 'exec', peer['ns'], 'sysctl', '-qw', 'net.ipv4.ip_forward=1'])
        cmd(['ip', '-n', peer['ns'], 'route', 'add', '198.19.226.0/30', 'via', peer['local']])
        cleanup.enter_context(configuration_case(config, request, config.get_config()))
        configure(config, peer)
        config.commit()
        encrypted_ping(peer, '198.19.227.2', tmp_path, host=hosts[0])
        assert_operational_output('show vpn ipsec child-sa peer SITE221', '198.19.226.0/30', '198.19.227.0/30')


@pytest.mark.parametrize('mode', ['vti', 'vti6'])
def test_encrypted_forwarding(config, request, tmp_path, mode):
    with site(tmp_path / 'peer', 221, mode) as peer, configuration_case(config, request, config.get_config()):
        configure(config, peer)
        if mode == 'vti':
            config.set('set vpn ipsec peer SITE221 force-udp-encapsulation')
            config.set('set vpn ipsec peer SITE221 child LAN start-action initiate')
        config.commit()
        if mode == 'vti':
            wait_for(lambda: association('SITE221'), lambda sa: 'INSTALLED' in sa,
                     description='initiator negotiation before traffic')
        encrypted_ping(peer, peer['inner'] + '.2', tmp_path, udp=mode == 'vti')
        assert_operational_output('show vpn ipsec child-sa peer SITE221', 'INSTALLED', 'SITE221@LAN')
        assert_ping_reply('2001:db8:abcd:221::2')
        assert_operational_output('show vpn ipsec policies interface vti221', 'dir out')


def test_routing_and_peer_isolation(config, request, tmp_path):
    with ExitStack() as cleanup:
        first = cleanup.enter_context(site(tmp_path / 'first', 222))
        second = cleanup.enter_context(site(tmp_path / 'second', 223))
        cleanup.enter_context(configuration_case(config, request, config.get_config()))
        configure(config, first)
        configure(config, second)
        config.set('set vrf name IKE222 table 42222')
        bgp = 'set vrf name IKE222 protocols bgp'
        config.set(bgp + ' local-as 65222 parameters router-id 198.19.222.1')
        config.set(bgp + ' parameters ebgp-requires-policy disable')
        config.set(bgp + ' neighbor 198.19.222.2 remote-as 65223 timers connect 1')
        config.set(bgp + ' neighbor 198.19.222.2 address-family ipv4-unicast')
        config.commit()
        # Move just the link into an existing VRF so its own membership change must update conntrack.
        config.set('set interfaces ipsec ipsec222 vrf IKE222')
        config.commit()
        assert_vrf_conntrack_zone('IKE222', 'ipsec222', absent=('ipsec223',))
        assert_ping_reply('198.19.223.2', timeout=20)
        assert_ping_reply('198.19.222.2', vrf='IKE222', timeout=20)
        cmd(['ip', '-n', first['ns'], 'addr', 'add', '198.19.224.2/32', 'dev', 'lo'])
        root = Path(cleanup.enter_context(TemporaryDirectory()))
        root.chmod(0o755)
        cleanup.enter_context(processes(root / 'peer', first['ns'], """
router bgp 65223
 bgp router-id 198.19.222.2
 no bgp ebgp-requires-policy
 neighbor 198.19.222.1 remote-as 65222
 address-family ipv4 unicast
  network 198.19.224.2/32
 exit-address-family
exit
""", daemons=('mgmtd', 'zebra', 'bgpd')))
        assert_ping_reply('198.19.224.2', vrf='IKE222', timeout=50)
        assert 'proto bgp' in cmd(['ip', 'route', 'show', 'vrf', 'IKE222', '198.19.224.2/32'])
        encrypted_ping(first, '198.19.224.2', tmp_path, 'IKE222')
        assert_operational_output('show vpn ipsec policies interface ipsec222', 'dir out')
        assert_operational_output('show vpn ipsec peers SITE222', 'SITE222', absent=('SITE223',))
        ids = re.findall(r'#\d+', association('SITE223'))
        assert len(ids) >= 2
        assert_operational_output('rekey vpn ipsec peer SITE222 child LAN')
        assert_operational_output('reset vpn ipsec peer SITE222')
        assert_ping_reply('198.19.222.2', vrf='IKE222', timeout=20)
        cmd(['ip', '-n', first['ns'], 'link', 'set', 'uplink', 'down'])
        config.set('set vpn ipsec peer SITE222 disable')
        config.commit()
        wait_for(lambda: association('SITE222'), lambda sa: not sa,
                 description='disabled offline peer to be removed locally', timeout=10)
        assert ids == re.findall(r'#\d+', association('SITE223'))
        assert_ping_reply('198.19.223.2')
        assert_operational_output('restart vpn ipsec', 'restarted')
        assert_ping_reply('198.19.223.2', timeout=20)


def test_certificate_authentication(config, request, tmp_path):
    cmd(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
         '-subj', '/CN=IPsec test CA', '-days', '1', '-out', 'ca.pem', '-keyout', 'ca.key'], cwd=tmp_path)
    for host, identity in [('head', 'head225.test'), ('peer', 'branch225.test')]:
        cmd(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
             '-subj', '/CN=' + identity, '-addext', 'subjectAltName=DNS:' + identity,
             '-out', host + '.csr', '-keyout', host + '.key'], cwd=tmp_path)
        cmd(['openssl', 'x509', '-req', '-in', host + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
             '-copy_extensions', 'copy', '-days', '1', '-out', host + '.pem'], cwd=tmp_path)
    with ExitStack() as cleanup:
        for parent in [Path('/config/auth'), Path('/config/auth/ipsec')]:
            if not parent.exists():
                parent.mkdir(mode=0o700)
                cleanup.callback(parent.rmdir)
        for filename in ['head.pem', 'head.key', 'ca.pem']:
            target = Path('/config/auth/ipsec') / ('ipsectest-225-' + filename)
            with target.open('xb') as output:
                cleanup.callback(target.unlink)
                target.chmod(0o600)
                output.write((tmp_path / filename).read_bytes())
        peer = cleanup.enter_context(site(tmp_path / 'peer', 225, certificates=tmp_path))
        cleanup.enter_context(configuration_case(config, request, config.get_config()))
        configure(config, peer, certificates=True)
        config.set('set vpn ipsec peer SITE225 child LAN start-action responder')
        config.commit()
        cmd(peer['control'] + ['--initiate', '--child', 'branch-lan', '--timeout', '10'])
        encrypted_ping(peer, '198.19.225.2', tmp_path)
        assert_operational_output('show vpn ipsec ike-sa peer SITE225', 'ESTABLISHED', 'branch225.test')
