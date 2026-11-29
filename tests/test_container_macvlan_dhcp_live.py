"""Exercise the native Netavark proxy against a DHCP reservation across a tagged link."""

import json
import os
import subprocess

from nvyr.helpers.process import cmd
from smoketests.support import wait_for
from tests.test_containers_live import application, pytestmark, runtime


def test_macvlan_tagged_dhcp_reservation(runtime, tmp_path):
    upstream = 'mv-dhcp-peer'
    cmd(['ip', 'netns', 'add', upstream])
    try:
        cmd(['ip', 'link', 'add', 'mv-parent', 'type', 'veth', 'peer', 'name', 'uplink', 'netns', upstream])
        for prefix, interface in [(['ip'], 'mv-parent'), (['ip', '-n', upstream], 'uplink')]:
            cmd([*prefix, 'link', 'set', interface, 'up'])
            cmd([*prefix, 'link', 'add', 'link', interface, 'name', 'mvt20', 'type', 'vlan', 'id', '20'])
            cmd([*prefix, 'link', 'set', 'mvt20', 'up'])
        cmd(['ip', '-n', upstream, 'address', 'add', '192.0.2.1/24', 'dev', 'mvt20'])

        mac = '02:ab:cd:00:20:05'
        subnet = {'id': 1, 'subnet': '192.0.2.0/24', 'interface': 'mvt20', 'match-client-id': False,
                  'reservations': [{'hw-address': mac, 'ip-address': '192.0.2.5'}],
                  'option-data': [{'name': 'routers', 'data': '192.0.2.1'}]}
        server = {'interfaces-config': {'interfaces': ['mvt20']}, 'subnet4': [subnet],
                  'lease-database': {'type': 'memfile', 'persist': False},
                  'loggers': [{'name': 'kea-dhcp4', 'severity': 'INFO', 'output-options': [{'output': 'stdout'}]}]}
        config = tmp_path / 'server.json'
        config.write_text(json.dumps({'Dhcp4': server}))
        log = tmp_path / 'server.log'
        with log.open('w') as stdout:
            daemon = subprocess.Popen(['ip', 'netns', 'exec', upstream, 'kea-dhcp4', '-c', str(config)],
                                      env=os.environ | {'KEA_PIDFILE_DIR': str(tmp_path)},
                                      stdout=stdout, stderr=subprocess.STDOUT)
        try:
            wait_for(log.read_text, lambda text: 'DHCP4_STARTED' in text, description='test DHCP server')
            desired = {'network': {'MACLAN': {'driver': {'macvlan': {'source-interface': 'mvt20'}}, 'ipam': 'dhcp'}},
                       'name': {'CLIENT': {**application(), 'capability': ['net-raw'], 'network': {'MACLAN': {'mac-address': mac}}}}}
            for _ in range(2):
                runtime.apply(runtime.generate(desired))
                assert '192.0.2.5/24' in cmd(['podman', 'exec', 'CLIENT', 'ip', '-4', 'addr'])
                cmd(['podman', 'exec', 'CLIENT', 'ping', '-c', '1', '-W', '2', '192.0.2.1'])
                runtime.apply(runtime.generate({}))
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
    finally:
        cmd(['ip', 'netns', 'del', upstream])
