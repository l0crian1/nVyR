"""Read the same live endpoints and routes from the container, pod and network views."""

import json

from nvyr.helpers.container_operations import show
from nvyr.helpers.container_routes import route_view
from nvyr.helpers.process import cmd
from tests.test_container_dependencies_live import workload
from tests.test_containers_live import pytestmark, runtime


def test_attachment_routes_and_dependency_health(runtime):
    bridge = {'source-interface': 'br95', 'access-vlan': '95'}
    networks = {
        'SERVICES': {'driver': {'host-bridge': bridge}, 'disable-dns': {}, 'default-route-distance': '200',
                     'subnet': {'192.0.2.0/24': {'allocation-range': '192.0.2.10-192.0.2.20'}},
                     'route': {'203.0.113.0/24': {'next-hop': '192.0.2.1'}}},
        'WAN': {'subnet': {'198.51.100.0/24': {}, '2001:db8:100::/64': {}}, 'default-route-distance': '50'},
    }
    vpn = {**workload('true'), 'network': {'SERVICES': {'interface-name': 'lan0'},
                                           'WAN': {'id': '1', 'interface-name': 'wan0'}}}
    db = {**workload('true'), 'notify': 'healthy', 'health-check': {'command': 'true', 'interval': '1s'},
          'pod': 'WEB'}
    app = {**workload('true'), 'network-container': 'VPN', 'depends-on': {'DB': {'required': {}, 'start-after': {}}}}
    desired = {'network': networks, 'name': {'VPN': vpn, 'DB': db, 'APP': app},
               'pod': {'WEB': {'network': {'SERVICES': {'interface-name': 'svc0'}}}}}
    cmd(['ip', 'link', 'add', 'br95', 'type', 'bridge', 'vlan_filtering', '1'])
    try:
        cmd(['ip', 'link', 'set', 'br95', 'up'])
        runtime.apply(runtime.generate(desired, bridges={'br95': {'vlan-filtering': {}}}))
        net, = json.loads(show(runtime, 'networks', name='SERVICES', raw=True))
        assert (net['driver'], net['access_vlan'], net['ipam']) == ('host-bridge', '95', 'host-local')
        assert '192.0.2.10 – 192.0.2.20' in show(runtime, 'networks', name='SERVICES')
        pod, = json.loads(show(runtime, 'pods', name='WEB', raw=True))
        assert pod['networks'][0]['interface'] == 'svc0'
        assert pod['networks'][0]['host_veth'] == 'pd-WEB-0'
        details, = json.loads(show(runtime, 'containers', name='APP', detail=True, raw=True))
        assert {(a['interface'], a['host_veth']) for a in details['networks']} == {('lan0', 'pd-VPN-0'), ('wan0', 'pd-VPN-1')}
        assert details['dependencies'][0] == {'name': 'DB', 'state': 'active', 'health': 'healthy',
                                               'relationships': ['required', 'start-after']}

        view = json.loads(route_view(runtime.execute, 'APP', pod=False, raw=True))
        assert view['namespace'] == 'container VPN'
        assert {(r['family'], r['interface'], r['metric']) for r in view['routes'] if r['destination'] == 'default'} == {
            ('IPv4', 'wan0', 50), ('IPv4', 'lan0', 200), ('IPv6', 'wan0', 50)}
        pod_view = json.loads(route_view(runtime.execute, 'WEB', pod=True, raw=True))
        assert pod_view['namespace'] == 'pod WEB'
        assert any(r['destination'] == '203.0.113.0/24' and r['interface'] == 'svc0' for r in pod_view['routes'])
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['ip', 'link', 'del', 'br95'])
