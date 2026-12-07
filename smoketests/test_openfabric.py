"""Commit, edit and remove an OpenFabric circuit through the live configuration API."""

from nvyr.helpers.process import cmd
from smoketests.assertions import assert_config_names_unused
from smoketests.support import configuration_case


def test_openfabric_policy_and_circuit_removal(config, request):
    original = config.get_config()
    assert_config_names_unused(original, 'openfabric', 'dum41983', 'OF-SMOKE')
    with configuration_case(config, request, original):
        config.set('set interfaces dummy dum41983 address 192.0.2.83/32')
        config.set('set policy route-map OF-SMOKE rule 10 action permit')
        config.set('set protocols openfabric net 49.0001.0000.0000.0083.00')
        config.set('set protocols openfabric interface dum41983 address-family ipv4-unicast metric 23 timers hello-interval 2')
        config.set('set protocols openfabric interface lo address-family ipv4-unicast')
        config.set('set protocols openfabric timers triggered-csnp always')
        config.set('set protocols openfabric timers lsp-lifetime 2000 lsp-refresh 1500')
        config.set('set protocols openfabric authentication mode md5 password smoke-test')
        config.set('set protocols openfabric spf delay initial 5 short 10 long 50 hold-down 100 time-to-learn 50')
        config.set('set protocols openfabric address-family ipv4-unicast redistribute babel metric 10 route-map OF-SMOKE')
        config.set('set protocols openfabric address-family ipv6-unicast default-originate always metric 20')
        config.commit()
        assert 'dum41983' in cmd(['openfabric.nvyr.op', 'show', 'show openfabric interface dum41983'])
        assert 'Area nvyr' in cmd(['openfabric.nvyr.op', 'show', 'show openfabric summary'])
        assert 'redistribute ipv4 babel metric 10 route-map OF-SMOKE' in cmd(['vtysh', '-c', 'show running-config'])

        config.delete('delete protocols openfabric address-family')
        config.delete('delete protocols openfabric authentication')
        config.delete('delete protocols openfabric spf')
        config.commit()
        native = cmd(['vtysh', '-d', 'fabricd', '-c', 'show running-config'])
        for command in ('redistribute ipv4 babel', 'default-information originate', 'domain-password', 'spf-delay-ietf'):
            assert command not in native

        config.delete('delete protocols openfabric')
        config.commit()
        assert 'router openfabric' not in cmd(['vtysh', '-c', 'show running-config'])
