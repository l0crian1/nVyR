"""Exercise the CLI boundary between ingress shaping and service VRFs."""

from nvyr.helpers import service_vrf
from nvyr.helpers.process import cmd
from smoketests.assertions import assert_config_commit_rejected, assert_config_names_unused
from smoketests.support import configuration_case, wait_for


def test_moving_redirect_target_requires_detach(config, request):
    original = config.get_config()
    assert_config_names_unused(original, 'dum49821', 'ifb49821', 'SMOKEQOS')
    with configuration_case(config, request, original):
        config.set('set interfaces dummy dum49821')
        config.set('set interfaces input ifb49821')
        config.set('set service-vrf name SMOKEQOS')
        config.set('set qos interface dum49821 ingress redirect ifb49821')
        config.commit()

        def ingress():
            return cmd(['tc', 'filter', 'show', 'dev', 'dum49821', 'ingress'])

        assert 'ifb49821' in ingress()
        config.set('set interfaces input ifb49821 service-vrf SMOKEQOS')
        assert_config_commit_rejected(config, 'same service VRF')
        config.discard()
        wait_for(ingress, lambda value: 'ifb49821' in value, description='restored ingress redirect target')

        config.delete('delete qos interface dum49821')
        config.set('set interfaces input ifb49821 service-vrf SMOKEQOS')
        config.commit()
        assert not ingress().strip()
        cmd(service_vrf.command('SMOKEQOS', ['ip', 'link', 'show', 'dev', 'ifb49821']))
