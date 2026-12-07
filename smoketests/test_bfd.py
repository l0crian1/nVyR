"""Commit, edit and delete BFD configuration with an unreachable peer."""

from nvyr.helpers.process import cmd
from smoketests.assertions import assert_config_names_unused
from smoketests.support import configuration_case


def test_bfd_profile_and_admin_down(config, request):
    original = config.get_config()
    assert_config_names_unused(original, 'SMOKEBFD', 'smoke-bfd')
    with configuration_case(config, request, original):
        config.set('set protocols bfd profile SMOKEBFD transmit-interval 150')
        config.set('set protocols bfd peer smoke-bfd remote-address 192.0.2.251')
        config.set('set protocols bfd peer smoke-bfd profile SMOKEBFD')
        config.set('set protocols bfd peer smoke-bfd disable')
        config.commit()
        assert '192.0.2.251' in cmd(['bfd.nvyr.op', 'show', 'show bfd peers brief'])
        config.delete('delete protocols bfd peer smoke-bfd disable')
        config.set('set protocols bfd profile SMOKEBFD transmit-interval 200')
        config.commit()
        cmd(['bfd.nvyr.op', 'clear', 'clear bfd peer 192.0.2.251 counters'])
        config.delete('delete protocols bfd peer smoke-bfd')
        config.delete('delete protocols bfd profile SMOKEBFD')
        config.commit()
        assert 'SMOKEBFD' not in cmd(['vtysh', '-c', 'show running-config no-header'])
