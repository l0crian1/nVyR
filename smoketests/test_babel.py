"""Exercise live nVyR commits, FRR readback and per-link default changes."""

from nvyr.helpers.process import cmd
from smoketests.assertions import assert_config_names_unused
from smoketests.support import configuration_case


def test_wired_wireless_and_explicit_receive_cost(config, request):
    original = config.get_config()
    assert_config_names_unused(original, 'dum41982')
    with configuration_case(config, request, original):
        config.set('set interfaces dummy dum41982 address 192.0.2.82/32')
        base = 'set protocols babel interface dum41982'
        config.set(base + ' type wired receive-cost 110')
        config.commit()
        for mode in ('wired', 'wireless'):
            if mode == 'wireless':
                config.set(base + ' type wireless')
                config.commit()
            output = cmd(['babel.nvyr.op', 'show', 'show babel interface dum41982'])
            assert f'Operating mode is "{mode}"' in output
            assert 'Rxcost multiplier is 110' in output
