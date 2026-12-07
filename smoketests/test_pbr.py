"""Commit, edit, disable and remove PBR on the live router."""

from nvyr.helpers.process import cmd
from smoketests.assertions import assert_config_names_unused
from smoketests.support import configuration_case, wait_for


def test_ingress_rules_follow_commits(config, request):
    original = config.get_config()
    assert_config_names_unused(original, 'dum41983', 'SMOKE-PBR', 'SMOKE-NH')
    with configuration_case(config, request, original):
        config.set('set interfaces dummy dum41983 address 198.19.83.1/24')
        config.set('set policy next-hop-group SMOKE-NH member 1 address 198.19.83.2 interface dum41983')
        config.set('set policy pbr SMOKE-PBR interface dum41983')
        config.set('set policy pbr SMOKE-PBR rule 10 match packet-mark 83')
        config.set('set policy pbr SMOKE-PBR rule 10 set next-hop-group SMOKE-NH')
        config.commit()

        def rules():
            return cmd(['ip', '-4', 'rule', 'show', 'iif', 'dum41983'])

        wait_for(rules, lambda text: 'fwmark 0x53' in text, description='installed marked policy')
        config.set('set policy pbr SMOKE-PBR rule 10 match packet-mark 84')
        config.commit()
        wait_for(rules, lambda text: 'fwmark 0x54' in text and 'fwmark 0x53' not in text,
                 description='replaced mark selector')

        config.set('set policy pbr SMOKE-PBR rule 10 disable')
        config.commit()
        wait_for(rules, lambda text: 'fwmark' not in text, description='withdrawn policy rule')
        config.delete('delete policy pbr SMOKE-PBR')
        config.delete('delete policy next-hop-group SMOKE-NH')
        config.commit()
        assert 'SMOKE-' not in cmd(['vtysh', '-c', 'show running-config no-header'])
