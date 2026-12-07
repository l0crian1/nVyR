"""Forward real traffic through PBR on an isolated Linux router using the packaged FRR."""

from contextlib import ExitStack
from pathlib import Path
import shutil
import uuid

from functionaltests.mpls_peer import processes
from nvyr.config_scripts import policy_pbr
from nvyr.helpers import frr_pbr
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.support import wait_for


def test_firewall_mark_and_ipv6_next_hop():
    prefix = 'pb' + uuid.uuid4().hex[:8]
    client, router, server = [prefix + suffix for suffix in ('c', 'r', 's')]
    directory = Path('/run/frr') / router
    with ExitStack() as cleanup:
        for node in (client, router, server):
            cmd(['ip', 'netns', 'add', node])
            cleanup.callback(cmd, ['ip', 'netns', 'del', node])
            cmd(['ip', '-n', node, 'link', 'set', 'lo', 'up'])

        for node, port, subnet in ((client, 'lan', 1), (server, 'wan', 2)):
            cmd(['ip', '-n', router, 'link', 'add', port, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', node])
            for ns, link, host in ((router, port, 1), (node, 'eth0', 2)):
                cmd(['ip', '-n', ns, 'link', 'set', link, 'up'])
                cmd(['ip', '-n', ns, 'address', 'add', f'198.18.{subnet}.{host}/24', 'dev', link])
                cmd(['ip', '-n', ns, '-6', 'address', 'add', f'2001:db8:{subnet}::{host}/64', 'dev', link, 'nodad'])
            cmd(['ip', '-n', node, 'route', 'add', 'default', 'via', f'198.18.{subnet}.1'])
            cmd(['ip', '-n', node, '-6', 'route', 'add', 'default', 'via', f'2001:db8:{subnet}::1'])

        cmd(['ip', '-n', server, 'address', 'add', '203.0.113.10/32', 'dev', 'lo'])
        cmd(['ip', '-n', server, '-6', 'address', 'add', '2001:db8:77::10/128', 'dev', 'lo', 'nodad'])
        run = ['ip', 'netns', 'exec', router]
        cmd([*run, 'sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1',
             'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.wan.rp_filter=0'])
        cmd([*run, 'nft', 'add table inet marking'])
        cmd([*run, 'nft', 'add chain inet marking pre { type filter hook prerouting priority raw; }'])
        cmd([*run, 'nft', 'add rule inet marking pre iifname "lan" ip dscp ef meta mark set 20'])

        config = {
            'groups': {'G': {'member': {'1': {'address': '198.18.2.2', 'interface': 'wan'}}}},
            'policies': {'CLIENTS': {'interface': ['lan'], 'rule': {
                '10': {'match': {'packet-mark': '20'}, 'set': {'next-hop-group': 'G'}},
                '20': {'match': {'destination-address': '2001:db8:77::/64'},
                       'set': {'next-hop': {'2001:db8:2::2': {'interface': 'wan'}}}},
            }}},
            'vrfs': {},
        }
        policy_pbr.verify(config, None)
        native = frr_pbr.adapter.replace('', policy_pbr.generate(config, None))
        cleanup.callback(shutil.rmtree, directory)
        cleanup.enter_context(processes(directory, router, native, daemons=('zebra', 'pbrd')))

        ping = ['ip', 'netns', 'exec', client, 'ping', '-n', '-c', '1', '-W', '1']
        for args in (['-4', '-Q', '0xb8', '203.0.113.10'], ['-6', '2001:db8:77::10']):
            wait_for(lambda: rc_cmd([*ping, *args]), lambda result: result[0] == 0,
                     description=f'PBR forwards {args[-1]}', timeout=15)
        # The router has no ordinary route to the server's /32. Only marked packets should arrive.
        assert rc_cmd([*ping, '-4', '-Q', '0', '203.0.113.10'])[0] != 0

        # A discard policy must survive replay of the actual FRR writer output.
        vty = ['vtysh', '--vty_socket', str(directory)]
        configure = [*vty, '-c', 'configure terminal']
        header = 'pbr-map CLIENTS seq 1'
        cmd([*configure, '-c', header, '-c', 'match dst-ip 203.0.113.10/32', '-c', 'set nexthop blackhole'])
        snapshot = cmd([*vty, '-c', 'show running-config no-header'])
        block = snapshot.split(header + '\n', 1)[1].split('\nexit', 1)[0]
        assert ' set nexthop blackhole' in block.splitlines()

        cmd([*configure, '-c', 'no ' + header])
        wait_for(lambda: rc_cmd([*ping, '-4', '-Q', '0xb8', '203.0.113.10']), lambda result: result[0] == 0,
                 description='marked forwarding restored')
        replay = directory / 'blackhole.conf'
        replay.write_text(header + '\n' + block + '\nexit\n')
        cmd([*vty, '-f', str(replay)])
        wait_for(lambda: cmd([*run, 'ip', '-4', 'rule', 'show', 'iif', 'lan']),
                 lambda rules: 'to 203.0.113.10' in rules, description='replayed blackhole rule installed')
        assert rc_cmd([*ping, '-4', '-Q', '0xb8', '203.0.113.10'])[0] != 0
