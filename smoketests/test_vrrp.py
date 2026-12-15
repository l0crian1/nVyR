"""VRRPv2 CLI lifecycle and validation on an isolated virtual Ethernet pair."""

from nvyr.helpers import vrrp
from nvyr.helpers.process import cmd
from smoketests.assertions import assert_config_commit_rejected, assert_config_names_unused
from smoketests.support import wait_for


def test_group_reload_disable_and_remove(config):
    original = config.get_config()
    assert_config_names_unused(original, 'veth43861', 'veth43862', 'SMOKEGW')
    try:
        config.set('set interfaces virtual-ethernet veth43861 peer-name veth43862 address 192.0.2.101/29')
        config.set('set interfaces virtual-ethernet veth43862 peer-name veth43861')
        config.set('set protocols vrrp group SMOKEGW interface veth43861 vrid 193 version 2 address 192.0.2.102/29')
        config.commit()

        wait_for(vrrp.snapshot, lambda data: data.get('SMOKEGW', {}).get('state') == 2,
                 description='VRRPv2 election', timeout=12)
        before = cmd(['systemctl', 'show', vrrp.UNIT, '-p', 'MainPID', '--value'])
        config.set('set protocols vrrp group SMOKEGW advertisement-interval 111')
        assert_config_commit_rejected(config, 'whole seconds')
        config.discard()
        config.set('set protocols vrrp group SMOKEGW priority 120')
        config.commit()
        assert before == cmd(['systemctl', 'show', vrrp.UNIT, '-p', 'MainPID', '--value'])
        assert vrrp.snapshot()['SMOKEGW']['effective_priority'] == 120

        config.set('set protocols vrrp group SMOKEGW disable')
        config.commit()
        assert 'SMOKEGW' not in vrrp.snapshot()
        assert '192.0.2.102' not in cmd(['ip', 'address', 'show', 'dev', 'veth43861'])
    finally:
        config.discard()
        config.load(original, replace=True)
        config.commit()
