from copy import deepcopy
import json
import os

import pytest
from nvyr.config_session import CommitError
from nvyr.engine import Engine
from nvyr.helpers import static_local
from nvyr.schema import Schema
from nvyr.storage import Store
from tests.lifecycle import recorded_registry


@pytest.fixture
def kernel_local_routes(monkeypatch):
    routes = {}

    def update(action, key, device):
        if action == 'del':
            del routes[key]
        else:
            routes[key] = device

    monkeypatch.setattr(static_local, 'installed', routes.copy)
    monkeypatch.setattr(static_local, 'update', update)
    return routes


@pytest.fixture(autouse=True)
def isolated_umask():
    """Entry-point tests may set a private umask; do not leak it to later tests."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


@pytest.fixture(autouse=True)
def isolated_network_profiles(tmp_path, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from nvyr.config_scripts import protocols_bgp, system_static_hosts, system_timezone
    from nvyr.helpers import logging_runtime, task_schedule, firewall_lists
    monkeypatch.setattr(firewall_lists, "manager", firewall_lists.Manager(tmp_path / "lists"))
    from nvyr.helpers import dns_forwarding, lldp, ipsec, vrrp

    # Engine unit tests must not start or stop the host's DNS service.
    monkeypatch.setattr(dns_forwarding, 'install', lambda plan: None)
    monkeypatch.setattr(lldp, 'install', lambda plan: None)
    monkeypatch.setattr(vrrp, 'install', lambda plan: None)
    # Unit tests can stage credentials and exercise rollback inside a private directory.
    monkeypatch.setattr(ipsec, 'RUNTIME', tmp_path / 'ipsec')
    monkeypatch.setattr(ipsec, 'cmd', lambda argv: '')
    monkeypatch.setattr(ipsec, 'run', lambda argv: 0)
    monkeypatch.setattr(ipsec, 'rc_cmd', lambda argv: (0, ''))

    monkeypatch.setattr(task_schedule, 'UNITS', tmp_path)
    monkeypatch.setattr(task_schedule, 'LOGS', tmp_path / 'task-logs')
    monkeypatch.setattr(task_schedule, 'cmd', lambda argv: '')
    from nvyr.config_scripts import vrf_bind_to_all
    from nvyr.helpers import kernel_settings
    from nvyr.helpers import cpu_settings

    # Unit engine startup must never change the development host's CPU governor.
    monkeypatch.setattr(cpu_settings, 'ROOT', tmp_path / 'cpufreq')
    monkeypatch.setattr(cpu_settings, 'BASELINE', tmp_path / 'cpu-baseline.json')

    # Default timezone recovery must never replace the test host's localtime files.
    monkeypatch.setattr(system_timezone, 'LOCALTIME', tmp_path / 'localtime')
    monkeypatch.setattr(system_timezone, 'TIMEZONE', tmp_path / 'timezone')
    monkeypatch.setattr(system_static_hosts, 'HOSTS_PATH', tmp_path / 'static-hosts')

    monkeypatch.setattr(kernel_settings, 'manager', SimpleNamespace(transaction=lambda *args, **kwargs: nullcontext()))
    monkeypatch.setattr(vrf_bind_to_all, 'manager', kernel_settings.manager)
    monkeypatch.setattr(logging_runtime, "install", lambda *args, **kwargs: None)
    monkeypatch.setattr(logging_runtime, "cleanup", lambda *args, **kwargs: None)
    monkeypatch.setattr(logging_runtime, "prepare_groups", lambda *args, **kwargs: None)
    monkeypatch.setattr(logging_runtime, "apply_conntrack", lambda *args, **kwargs: None)
    from nvyr.helpers import interfaces, suggestors, nftables, ssh, accounts, system, frr_reload, kea, ntp
    from nvyr.config_scripts import container as containers

    monkeypatch.setattr(system, 'apply_hostname', lambda *args, **kwargs: None)
    monkeypatch.setattr(accounts.manager, 'verify', lambda *args, **kwargs: None)
    monkeypatch.setattr(accounts.manager, 'apply', lambda *args, **kwargs: None)

    # Only opt-in container tests may program the real packet filter.
    monkeypatch.setattr(nftables, 'manager', SimpleNamespace(apply=lambda *args, **kwargs: None,
                                                          named_chains=lambda: [], flowtables=lambda: [], icmp_groups=lambda: [], singleton_groups=lambda: [], match_groups=lambda: [], maps=lambda: [], rule_limits=lambda: [], named_state=lambda: [], table_exists=lambda name: False))
    monkeypatch.setattr(ssh, 'manager', SimpleNamespace(apply=lambda *args, **kwargs: None))
    monkeypatch.setattr(ntp, 'manager', SimpleNamespace(apply=lambda *args, **kwargs: None))
    monkeypatch.setattr(kea, 'manager', SimpleNamespace(apply=lambda *args, **kwargs: None))
    monkeypatch.setattr(containers.worker, 'run_apply', lambda *args, **kwargs: None)
    monkeypatch.setattr(frr_reload, 'manager', SimpleNamespace(apply=lambda *args, **kwargs: None))
    monkeypatch.setattr(suggestors, 'cmd', lambda command: '[]')
    monkeypatch.setattr(protocols_bgp, 'local_addresses', lambda **kwargs: set())

    # Ordinary engine tests never program interfaces or contact the real daemon.
    monkeypatch.setattr(interfaces, 'manager', SimpleNamespace(
        apply=lambda *args, **kwargs: None, validate=lambda *args, **kwargs: None,
        replace=lambda *args, **kwargs: None,
        request=lambda *args, **kwargs: {}))


@pytest.fixture
def engine(tmp_path):
    schema = Schema.bundled()
    modules = recorded_registry(schema)

    def generate_container(configuration, context):
        # Engine tests exercise schema/verification; native generation has its own tests.
        modules['container']._stage('generate', context)
        return None

    modules['container'].generate = generate_container
    return Engine(schema, modules, Store(tmp_path))


@pytest.fixture
def session(engine):
    return engine.open("alice", "/dev/pts/1")


@pytest.fixture
def controller(engine):
    from nvyr.controller import Controller

    return Controller(engine)


@pytest.fixture
def local_session(controller, engine, session):
    """Use real parsing, candidate mutations, defaults, verification, and commits."""
    class LocalSession:
        def set(self, command):
            """Stage a full CLI command through the real controller."""
            return controller.execute(command, session)

        def delete(self, command):
            """Exercise dependency checks when removing configuration."""
            return controller.execute(command, session)

        def commit(self):
            """Match ConfigurationSession's result-to-exception contract."""
            result = engine.commit(session)
            if any(not unit['success'] for unit in result['results'].values()):
                raise CommitError(result)
            return result

        def get_config(self, source='running'):
            """Return an independent explicit configuration snapshot."""
            configuration = engine.view(session) if source == 'candidate' else engine.running
            return deepcopy(configuration)

        def load(self, configuration, *, replace=True):
            return controller.load(session, json.dumps(configuration), replace=replace)

        def discard(self):
            """Drop failed candidate operations before local teardown."""
            return engine.discard(session)

    return LocalSession()
