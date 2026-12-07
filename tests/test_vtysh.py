"""Shared vtysh output preserves native text and exposes validated JSON."""

import pytest

from nvyr.helpers import vtysh
from nvyr.helpers.process import CommandError


def test_text_preserves_frr_formatting(monkeypatch):
    calls = []
    output = 'Codes: S - static\n\nS>* 192.0.2.0/24 [1/0] blackhole\n'
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or output)

    assert vtysh.show(['show', 'ip', 'route', 'static']) == output
    assert calls == [['vtysh', '-c', 'show ip route static']]


def test_raw_selects_json_without_changing_its_structure(monkeypatch):
    calls = []
    output = '{"default": {"routes": []}}\n'
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or output)

    assert vtysh.show(['show', 'static', 'routes'], raw=True) == output
    assert calls == [['vtysh', '-c', 'show static routes json']]


@pytest.mark.parametrize('output', ['', 'Unknown command', "{'routes': []}", '{}\n{}\n'])
def test_raw_rejects_non_json_output(monkeypatch, output):
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: output)

    with pytest.raises(CommandError, match='FRR did not return valid JSON'):
        vtysh.show(['show', 'static', 'routes'], raw=True)


def test_frr_failures_remain_errors(monkeypatch):
    def failed(argv):
        raise CommandError('staticd is not running')

    monkeypatch.setattr(vtysh, 'cmd', failed)
    with pytest.raises(CommandError, match='staticd is not running'):
        vtysh.show(['show', 'static', 'routes'])


@pytest.mark.parametrize('words', [
    [], ['configure', 'terminal'], ['show', 'ip\nconfigure terminal'],
    ['show', 'ip;configure'], ['show', 'ip\x00'], ['show', '"ip"'],
    ['show', 'ip', None],
])
def test_commands_cannot_embed_additional_vty_or_shell_input(monkeypatch, words):
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: pytest.fail('Unsafe command executed'))

    with pytest.raises(ValueError, match='single FRR show command'):
        vtysh.show(words)


def test_clear_passes_literal_star_without_shell_expansion(monkeypatch):
    calls = []
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or '')
    assert vtysh.clear(('clear', 'bgp', 'vrf', 'BLUE', '*', 'soft', 'in')) == ''
    assert calls == [['vtysh', '-c', 'clear bgp vrf BLUE * soft in']]


@pytest.mark.parametrize('words', [
    [], ['clear', 'bgp'], ['clear', 'ip', 'route'], ['show', 'bgp', 'summary'],
    ['clear', 'bgp', '*\nconfigure terminal'], ['clear', 'bgp', '192.0.2.2;exit'],
    ['clear', 'bgp', None], ['clear', 'bgp', '192.0.2.*'],
    ['clear', 'route-map'], ['clear', 'route-map', 'counters', '*'],
    ['clear', 'route-map', 'counters', 'IMPORT;exit'],
    ['clear', 'route-map', 'counters', 'IMPORT\nconfigure terminal'],
    ['clear', 'route-map', 'counters', 'IMPORT', 'extra'],
    ['clear', 'ip', 'ospf'], ['clear', 'ipv6', 'ospf6'],
    ['clear', 'ip', 'ospf', 'process;exit'],
    ['clear', 'ipv6', 'ospf6', 'interface', 'eth0\nconfigure terminal'],
    ['clear', 'openfabric'], ['clear', 'openfabric', 'neighbor', '*'],
    ['clear', 'openfabric', 'neighbor', 'leaf', 'extra'],
    ['clear', 'ip', 'rip', 'extra'], ['clear', 'ipv6', 'ripng', 'vrf'],
    ['clear', 'ip', 'rip', 'vrf', 'BLUE;exit'],
    ['clear', 'ipv6', 'ripng', 'vrf', 'BLUE\nconfigure terminal'],
    ['clear', 'mpls', 'ldp'], ['clear', 'mpls', 'ldp', 'neighbor', '*'],
    ['clear', 'mpls', 'ldp', 'neighbor', '192.0.2.1;exit'],
    ['clear', 'mpls', 'ldp', 'neighbor', '2001:db8::1\nconfigure terminal'],
])
def test_clear_rejects_other_commands_and_embedded_input(monkeypatch, words):
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: pytest.fail('Unsafe reset executed'))
    with pytest.raises(ValueError, match='single FRR clear bgp, ospf, isis, openfabric, rip, ripng, evpn, mpls ldp, or route-map counters command'):
        vtysh.clear(words)


@pytest.mark.parametrize('words', [
    ['clear', 'ip', 'rip'], ['clear', 'ipv6', 'ripng'],
    ['clear', 'ip', 'rip', 'vrf', 'default'], ['clear', 'ipv6', 'ripng', 'vrf', 'BLUE'],
])
def test_clear_rip_preserves_native_scope(monkeypatch, words):
    calls = []
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or '')

    vtysh.clear(words)

    assert calls == [['vtysh', '-c', ' '.join(words)]]


@pytest.mark.parametrize('words', [
    ['clear', 'ip', 'ospf', 'vrf', 'BLUE', 'process'],
    ['clear', 'ipv6', 'ospf6', 'process', 'vrf', 'BLUE'],
])
def test_clear_ospf_preserves_native_token_order(monkeypatch, words):
    calls = []
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or '')

    vtysh.clear(words)

    assert calls == [['vtysh', '-c', ' '.join(words)]]


@pytest.mark.parametrize('selector', [[], ['0000.0000.0001']])
def test_clear_openfabric_neighbor(monkeypatch, selector):
    calls = []
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or '')
    words = ['clear', 'openfabric', 'neighbor', *selector]
    vtysh.clear(words)
    assert calls == [['vtysh', '-c', ' '.join(words)]]


def test_clear_route_map_all_or_named(monkeypatch):
    calls = []
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or '')

    vtysh.clear(('clear', 'route-map', 'counters'))
    vtysh.clear(('clear', 'route-map', 'counters', 'IMPORT'))

    assert calls == [['vtysh', '-c', 'clear route-map counters'],
                     ['vtysh', '-c', 'clear route-map counters IMPORT']]


@pytest.mark.parametrize('address', [None, '192.0.2.1', '2001:db8::1'])
def test_clear_ldp_preserves_native_transport_selector(monkeypatch, address):
    calls = []
    monkeypatch.setattr(vtysh, 'cmd', lambda argv: calls.append(argv) or '')
    words = ['clear', 'mpls', 'ldp', 'neighbor']
    if address:
        words.append(address)
    vtysh.clear(words)
    assert calls == [['vtysh', '-c', ' '.join(words)]]
