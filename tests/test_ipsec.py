import pytest

from nvyr.config_scripts import vpn_ipsec
from nvyr.errors import RouterError, ValidationError
from nvyr.helpers import interfaces, ipsec, ipsec_interfaces


def configuration():
    return {'xfrm': {'ipsec10': {'interface-id': '10'}}, 'vti': {},
            'vpn': {'ike-profile': {'IKE': {}}, 'esp-profile': {'ESP': {}}, 'peer': {
                'SITE': {'ike-profile': 'IKE', 'remote-address': '192.0.2.2',
                         'authentication': {'local-id': '@head', 'remote-id': '@branch', 'pre-shared-key': 'test secret'},
                         'child': {'LAN': {'interface': 'ipsec10', 'esp-profile': 'ESP'}}}}}}


def test_routed_child_and_numeric_proposal_order():
    tree = configuration()
    entries = {'10': {'encryption': 'aes256', 'integrity': 'sha384'}, '2': {'encryption': 'aes128gcm16'}}
    tree['vpn']['esp-profile']['ESP']['proposal'] = entries
    vpn_ipsec.verify(tree, None)
    content = vpn_ipsec.generate(tree, None)['swanctl.conf'].decode()
    assert 'if_id_in = 10' in content and 'if_id_out = 10' in content
    assert 'esp_proposals = aes128gcm16,aes256-sha384' in content
    assert 'test secret' not in content


def test_policy_and_routed_references():
    tree = configuration()
    child = tree['vpn']['peer']['SITE']['child']['LAN']
    child['interface'] = 'eth0'
    with pytest.raises(ValidationError, match='XFRM or VTI'):
        vpn_ipsec.verify(tree, None)
    del child['interface']
    child['local-prefix'] = ['10.10.0.0/16']
    with pytest.raises(ValidationError, match='selector families'):
        vpn_ipsec.verify(tree, None)
    child['remote-prefix'] = ['10.20.0.0/16']
    vpn_ipsec.verify(tree, None)
    assert 'if_id_in' not in vpn_ipsec.generate(tree, None)['swanctl.conf'].decode()


def test_mismatched_outer_address_families():
    tree = configuration()
    tree['vpn']['peer']['SITE']['local-address'] = '2001:db8::1'
    with pytest.raises(ValidationError, match='remote endpoint family'):
        vpn_ipsec.verify(tree, None)


def test_incompatible_transforms_and_duplicate_link_ids():
    profile = {'P': {'proposal': {'1': {'encryption': 'aes256gcm16', 'integrity': 'sha256'}}}}
    with pytest.raises(ValidationError, match='integrity'):
        vpn_ipsec.verify_proposals(profile, False)
    profiles = {'ipsec1': {'interface-id': '42'}, 'ipsec2': {'interface-id': '42'}}
    with pytest.raises(ValidationError, match='unique interface-id'):
        ipsec_interfaces.definitions({'profiles': profiles, 'ports': set(), 'vrfs': {}}, 'ipsec')


def test_routed_interface_policy_commit(local_session, monkeypatch):
    applied = {}
    monkeypatch.setattr(interfaces.manager, 'replace', lambda owner, links, **kwargs: applied.update(links))
    local_session.set('set interfaces ipsec ipsec10 interface-id 10 link-group 42')
    local_session.set('set interfaces ipsec ipsec10 ip disable-forwarding')
    local_session.set('set interfaces ipsec ipsec10 ipv6 hop-limit 48')
    local_session.set('set interfaces vti vti10 source-address 192.0.2.1 remote-address 192.0.2.2 link-group 43')
    local_session.set('set interfaces vti vti10 key inbound 10')
    local_session.set('set interfaces vti vti10 key outbound 10')
    local_session.set('set interfaces vti vti10 ipv6 link-local-address fe80::10')
    local_session.commit()

    assert applied['ipsec10']['attributes']['link-group'] == 42
    assert applied['ipsec10']['ip-options'] == {'ip': {'disable-forwarding': True}, 'ipv6': {'hop-limit': '48'}}
    assert applied['vti10']['attributes']['link-group'] == 43
    assert applied['vti10']['ip-options'] == {'ipv6': {'link-local-address': 'fe80::10'}}


def test_front_door_validation_uses_candidate_interfaces_and_vrfs():
    profile = {'interface-id': '30', 'source-interface': 'eth0', 'source-vrf': 'WAN'}
    config = {'profiles': {'ipsec30': profile}, 'vrfs': {'WAN': {}}, 'ports': set(), 'inventory': {'eth0': {}}}
    with pytest.raises(ValidationError, match='choose source-interface or source-vrf'):
        ipsec_interfaces.definitions(config, 'ipsec')

    del profile['source-interface']
    profile['source-vrf'] = 'missing'
    with pytest.raises(ValidationError, match='source-vrf missing is not configured'):
        ipsec_interfaces.definitions(config, 'ipsec')
    del profile['source-vrf']
    for source in ('missing', 'ipsec30'):
        profile['source-interface'] = source
        with pytest.raises(ValidationError, match='different configured interface'):
            ipsec_interfaces.definitions(config, 'ipsec')


def test_failed_reload_restores_previous_configuration(monkeypatch, tmp_path):
    runtime = tmp_path / 'runtime'
    monkeypatch.setattr(ipsec, 'RUNTIME', runtime)
    loaded = []

    def reload():
        content = (runtime / 'current/swanctl.conf').read_bytes()
        loaded.append(content)
        if content == b'bad':
            raise RouterError('failed loading configuration')

    monkeypatch.setattr(ipsec, 'activate', reload)
    ipsec.install({'swanctl.conf': b'good', 'children.json': b'{}'})
    with pytest.raises(RouterError, match='failed loading'):
        ipsec.install({'swanctl.conf': b'bad', 'children.json': b'{}'})
    assert loaded == [b'good', b'bad', b'good']
    assert (runtime / 'current/swanctl.conf').read_bytes() == b'good'
