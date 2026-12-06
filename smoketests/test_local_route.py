"""IPv4 local delivery in the default and named routing tables."""

if __name__ == '__main__':
    import sys
    import pytest

    raise SystemExit(pytest.main([__file__, '-v', '-s', *sys.argv[1:]]))

from smoketests.assertions import (
    assert_config_names_unused, assert_configured_link_addresses, assert_local_route,
    assert_static_route_configured, assert_static_route_unconfigured,
)
from smoketests.support import configuration_case


def test_local_route_lifecycle(config, request):
    prefix = '192.0.2.231/32'
    original = config.get_config()
    assert_config_names_unused(original, 'LOCALSMOKE', prefix)
    with configuration_case(config, request, original):
        config.set('set vrf name LOCALSMOKE table 41108')
        config.set('set vrf name LOCALSMOKE protocols local-route 192.0.2.231/32 interface LOCALSMOKE')
        config.set('set protocols local-route 192.0.2.231/32 interface lo')
        config.commit()
        assert_local_route(prefix, table='local', device='lo')
        assert_local_route(prefix, table=41108, device='LOCALSMOKE')
        assert_configured_link_addresses('lo', absent=[prefix])
        assert_configured_link_addresses('LOCALSMOKE', absent=[prefix])
        assert_static_route_unconfigured(prefix, 'blackhole')

        config.set('set protocols static route 192.0.2.231/32 blackhole')
        config.set('set vrf name LOCALSMOKE protocols local-route 192.0.2.231/32 disable')
        config.commit()
        assert_static_route_configured(prefix, 'blackhole')
        assert_local_route(prefix, table='local', device='lo')
        assert_local_route(prefix, table=41108, device=None)

        config.delete('delete vrf name LOCALSMOKE protocols local-route 192.0.2.231/32 disable')
        config.delete('delete protocols local-route 192.0.2.231/32')
        config.commit()
        assert_local_route(prefix, table='local', device=None)
        assert_local_route(prefix, table=41108, device='LOCALSMOKE')
        assert_static_route_configured(prefix, 'blackhole')

        config.delete('delete vrf name LOCALSMOKE protocols local-route 192.0.2.231/32')
        config.commit()
        assert_local_route(prefix, table=41108, device=None)
