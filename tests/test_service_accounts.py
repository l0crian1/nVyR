from types import SimpleNamespace

import pytest

from nvyr.config_scripts import system_service_account as service
from nvyr.errors import RouterError, ValidationError
from nvyr.helpers import access, accounts
from nvyr.storage import atomic_json


def test_reservations_survive_removal_and_do_not_collide(tmp_path, monkeypatch):
    records = {'former': {'uid': 60000, 'active': False}}
    atomic_json(tmp_path / 'login/service-accounts.json', records)
    monkeypatch.setattr(accounts, 'manager', accounts.Manager())
    monkeypatch.setattr(service.pwd, 'getpwall', lambda: [])
    monkeypatch.setattr(service.grp, 'getgrall', lambda: [])
    tree = {'system': {'service-account': {'former': {}, 'new': {}, 'explicit': {'uid': '60001'}}}}
    values = dict(service.generate_missing(tree, 'service-account', tmp_path))
    assert values == {(*service.ROOT, 'former', 'uid'): '60000', (*service.ROOT, 'new', 'uid'): '60002'}
    context = SimpleNamespace(state_directory=tmp_path, effective=tree)
    with pytest.raises(ValidationError, match='reserved service identity'):
        service.verify({'new': {'uid': '60000'}}, context)
    with pytest.raises(ValidationError, match='reserved service identity'):
        service.verify({'former': {'uid': '60005'}}, context)
    with pytest.raises(ValidationError, match='reserved for a service'):
        accounts.manager.verify({'former': {}}, tmp_path)


def test_service_accounts_require_system_administrator():
    tree = {'system': {'service-account': {'apps': {}}}}
    token = access.role.set('net-admin')
    try:
        with pytest.raises(RouterError, match='sys-admin'):
            access.protect_service_accounts({}, tree)
        with pytest.raises(RouterError, match='sys-admin'):
            access.protect_service_accounts(tree, {})
        access.protect_service_accounts(tree, tree)
    finally:
        access.role.reset(token)

