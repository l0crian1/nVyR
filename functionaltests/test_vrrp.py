"""Two independent routers and a client/server pair on two isolated Ethernet segments."""

from contextlib import ExitStack
import json
import os
import subprocess

from nvyr.helpers import vrrp
from nvyr.helpers.process import cmd, rc_cmd, run
from smoketests.assertions import assert_config_names_unused, assert_vrf_conntrack_zone
from smoketests.support import wait_for


SEGMENTS = [('br871', 'lan', '198.18.171', '2001:db8:171'),
            ('br872', 'wan', '198.18.172', '2001:db8:172')]


def attach(stack, namespace, bridge, suffix, device):
    host = 'vrptest' + suffix
    cmd(['ip', 'link', 'add', host, 'type', 'veth', 'peer', 'name', device, 'netns', namespace])
    stack.callback(run, ['ip', 'link', 'del', host])
    cmd(['ip', 'link', 'set', host, 'master', bridge, 'up'])
    cmd(['ip', '-n', namespace, 'link', 'set', device, 'up'])


def test_synchronized_gateway_forwarding_and_recovery(config, tmp_path):
    original = config.get_config()
    assert_config_names_unused(original, 'br871', 'br872', 'dum871', 'VRRPLAB', 'GW871', 'GW872', 'GW60', 'GW61', 'GWS')

    def restore():
        config.discard()
        config.load(original, replace=True)
        config.commit()

    with ExitStack() as stack:
        stack.callback(restore)
        config.set('set vrf name VRRPLAB table 43871')
        config.set('set interfaces dummy dum871 description "Tracked uplink"')
        for family, server in [('ipv4', '198.18.172.10'), ('ipv6', '2001:db8:172::10')]:
            rules = original.get('firewall', {}).get(family, {}).get('forward', {}).get('filter', {}).get('rule', {})
            assert '43871' not in rules, f'IPv{family[-1]} forward rule 43871 is already in use'
            config.set(f'set firewall {family} forward filter rule 43871 action drop source-address {server} '
                       'connection state invalid')
        for bridge, _, v4, v6 in SEGMENTS:
            config.set(f'set interfaces bridge {bridge} vrf VRRPLAB address {v4}.1/24 address {v6}::1/64')
        config.commit()

        for namespace in ('vrrp-peer', 'vrrp-client', 'vrrp-server'):
            cmd(['ip', 'netns', 'add', namespace])
            stack.callback(run, ['ip', 'netns', 'del', namespace])
            cmd(['ip', '-n', namespace, 'link', 'set', 'lo', 'up'])

        peer_blocks = []
        for idx, (bridge, device, v4, v6) in enumerate(SEGMENTS):
            endpoint = 'vrrp-server' if idx else 'vrrp-client'
            for suffix, ns, last in [('p', 'vrrp-peer', 2), ('e', endpoint, 10)]:
                attach(stack, ns, bridge, suffix + str(idx), device)
                cmd(['ip', '-n', ns, 'addr', 'add', f'{v4}.{last}/24', 'dev', device])
                cmd(['ip', '-n', ns, '-6', 'addr', 'add', f'{v6}::{last}/64', 'dev', device, 'nodad'])
            cmd(['ip', '-n', endpoint, 'route', 'add', 'default', 'via', f'{v4}.254'])
            cmd(['ip', '-n', endpoint, '-6', 'route', 'add', 'default', 'via', f'fe80::{71 + idx}', 'dev', device])

            name = f'GW{871 + idx}'
            config.set(f'set protocols vrrp group {name} interface {bridge} vrid {71 + idx} '
                       f'address {v4}.254/24 priority 150')
            config.set(f'set protocols vrrp group {name} unicast source-address {v4}.1')
            config.set(f'set protocols vrrp group {name} unicast peer {v4}.2')
            config.set(f'set protocols vrrp sync-group GWS member {name}')
            peer_blocks.append(f"""vrrp_instance {name} {{
 interface {device}
 version 3
 virtual_router_id {71 + idx}
 priority 100
 unicast_src_ip {v4}.2
 unicast_peer {{
  {v4}.1
 }}
 virtual_ipaddress {{
  {v4}.254/24
 }}
}}""")

            name6 = f'GW6{idx}'
            config.set(f'set protocols vrrp group {name6} interface {bridge} vrid {71 + idx} priority 150')
            if idx == 0:
                config.set(f'set protocols vrrp group {name6} virtual-mac')
            config.set(f'set protocols vrrp group {name6} address {v6}::fe/64 address fe80::{71 + idx}/64')
            config.set(f'set protocols vrrp sync-group GWS member {name6}')
            peer_blocks.append(f"""vrrp_instance {name6} {{
 interface {device}
 version 3
 virtual_router_id {71 + idx}
 priority 100
 {'use_vmac' if idx == 0 else ''}
 virtual_ipaddress {{
  fe80::{71 + idx}/64
  {v6}::fe/64
 }}
}}""")

        config.set('set protocols vrrp sync-group GWS track interface dum871 decrement 70')
        config.commit()

        peer_blocks.append("""vrrp_sync_group GWS {
 group {
  GW871
  GW872
  GW60
  GW61
 }
}""")
        path = tmp_path / 'peer.conf'
        path.write_text('\n'.join(peer_blocks) + '\n')
        cmd(['ip', 'netns', 'exec', 'vrrp-peer', 'sysctl', '-qw', 'net.ipv4.ip_forward=1',
             'net.ipv6.conf.all.forwarding=1'])
        peer = subprocess.Popen(['ip', 'netns', 'exec', 'vrrp-peer', 'keepalived', '-n', '-P', '-f', str(path),
                                 '-p', str(tmp_path / 'parent.pid'), '-r', str(tmp_path / 'child.pid')],
                                env={**os.environ, 'TMPDIR': str(tmp_path)})
        stack.callback(peer.wait, 10)
        stack.callback(peer.terminate)

        def election(state, priority):
            def ready(records):
                return all(records.get(name, {}).get('state') == state
                           and records[name]['effective_priority'] == priority for name in ('GW871', 'GW872', 'GW60', 'GW61'))
            return wait_for(vrrp.snapshot, ready, timeout=20, description=f'All virtual routers in state {state}')

        def traffic(phase):
            for destination in ('198.18.172.10', '2001:db8:172::10'):
                probe = ['ip', 'netns', 'exec', 'vrrp-client', 'ping', '-n', '-c1', '-W1', destination]
                wait_for(lambda: rc_cmd(probe), lambda result: result[0] == 0, timeout=10,
                         description=f'Client reaching {destination} during {phase}')

        election(2, 150)
        assert_vrf_conntrack_zone('VRRPLAB', 'br871', 'br872', vrrp.vmac_name('GW60'))
        traffic('initial election')
        assert 'VRRPLAB' in cmd(['vrrp.nvyr.op', 'show', '--group', 'GW871'])
        assert 'GW6' in cmd(['vrrp.nvyr.op', 'show', '--sync-group', 'GWS'])

        # An unrelated address commit exercises netlink reconciliation on the active VIP's interface.
        config.set('set interfaces bridge br871 address 198.18.171.3/24')
        config.commit()
        addresses = json.loads(cmd(['ip', '-j', 'addr', 'show', 'dev', 'br871']))[0]['addr_info']
        assert any(addr['local'] == '198.18.171.254' for addr in addresses)

        config.set('set protocols vrrp sync-group GWS track interface dum871 decrement 65')
        config.commit()
        election(2, 150)
        config.set('set interfaces dummy dum871 disable')
        config.commit()
        election(1, 85)
        traffic('failover to peer')
        assert '198.18.171.2' in cmd(['vrrp.nvyr.op', 'show', '--group', 'GW871'])
        addresses = json.loads(cmd(['ip', '-n', 'vrrp-peer', '-j', 'addr', 'show', 'dev', 'wan']))[0]['addr_info']
        assert any(addr['local'] == '198.18.172.254' for addr in addresses)

        config.delete('delete interfaces dummy dum871 disable')
        config.commit()
        election(2, 150)
        traffic('failback to nVyR')
