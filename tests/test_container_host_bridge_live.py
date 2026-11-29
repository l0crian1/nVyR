"""Native Quadlet workload on a router bridge managed by netlinkd."""

from nvyr.helpers.process import cmd, rc_cmd
from tests.test_bridge_live import apply_bridge, topology
from tests.test_netlink_live import isolated
from tests.test_containers_live import application, host_link, pytestmark, runtime


def test_dual_stack_pod_survives_bridge_reapply(runtime, topology):
    manager, kernel, bridges = topology
    bridges['br90']['address'] = ['192.0.2.1/24', 'fd00:90::1/64']
    apply_bridge(manager, bridges)
    before = host_link('br90')['ifindex']

    network = {'driver': {'host-bridge': {'source-interface': 'br90'}}, 'disable-dns': {},
               'subnet': {'192.0.2.0/24': {}, 'fd00:90::/64': {'allocation-range': 'fd00:90::20/128'}}}
    desired = {'network': {'LAN': network},
               'pod': {'POD': {'network': {'LAN': {'address': ['192.0.2.20'], 'interface-name': 'lan0'}}}},
               'name': {'MEMBER': {**application(), 'capability': ['net-raw'], 'pod': 'POD'}}}
    try:
        runtime.apply(runtime.generate(desired, bridges=bridges))
        assert host_link('pd-POD-0')['master'] == 'br90'
        addresses = cmd(['podman', 'exec', 'MEMBER', 'ip', 'addr', 'show', 'lan0'])
        assert '192.0.2.20/24' in addresses and 'fd00:90::20/64' in addresses

        del bridges['br90']['member']['interface']['dum91']
        apply_bridge(manager, bridges)
        manager.reconcile()
        assert not manager.failures
        assert 'master' not in host_link('dum91')
        assert host_link('pd-POD-0')['master'] == 'br90'
        for tool, gateway, address in [('ping', '192.0.2.1', '192.0.2.20'), ('ping6', 'fd00:90::1', 'fd00:90::20')]:
            cmd(['podman', 'exec', 'MEMBER', tool, '-c', '2', '-W', '3', gateway])
            cmd(['ping', '-c', '2', '-W', '3', address])
    finally:
        runtime.apply(runtime.generate({}))

    assert host_link('br90')['ifindex'] == before
    assert host_link('dum90')['master'] == 'br90'
    assert rc_cmd(['ip', 'link', 'show', 'pd-POD-0'])[0] != 0
