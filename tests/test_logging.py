"""File routing, scoped commands, NFLOG ownership and rotation contracts."""

from copy import deepcopy
import json
import os
from types import SimpleNamespace

import pytest

from nvyr.config_scripts import logging as logging_script
from nvyr.errors import OperationalError, RouterError, ValidationError
from nvyr.helpers import log_reader, logging_formatters, logging_runtime, nftables_lifecycle
from tests.container_rendering import container_unit
from nvyr.op_scripts import logs
from nvyr.schema import Schema
from tests.lifecycle import firewall_context
from tests.test_firewall_enhancements import render


# The suite's host-isolation fixture replaces these service entry points.
# Capture them before fixtures run so these tests can exercise their real logic
# with only external processes and filesystem locations substituted.
INSTALL_LOGGING = logging_runtime.install
PREPARE_GROUPS = logging_runtime.prepare_groups
APPLY_CONNTRACK = logging_runtime.apply_conntrack


def test_conntrack_generation_selects_native_events_without_changing_accounting():
    from nvyr.config_scripts import firewall

    options = {'event': ['destroy', 'new'], 'filter': {'protocol': ['udp', 'tcp']}}
    configuration = {'firewall': {'global-options': {'connection-tracking': {'logging': options}}}}
    original = deepcopy(configuration)
    firewall.verify(configuration, firewall_context(configuration, {}, 'firewall', ('firewall',), previous_effective={}))
    prepared = logging_formatters.conntrack(configuration)
    assert prepared['mask'] == 5
    assert 'hash_enable=0' in prepared['contents']
    assert 'accept_proto_filter="tcp,udp"' in prepared['contents']
    assert 'PRINTFLOW' in prepared['contents']
    assert configuration == original
    assert logging_formatters.conntrack({}) is None


@pytest.mark.parametrize('options, events, message', [
    ({'filter': {'protocol': ['udp']}}, 'auto', 'at least one event'),
    ({'event': ['new']}, 'disable', 'requires events auto or enable'),
])
def test_conntrack_verification_rejects_incomplete_or_disabled_event_source(options, events, message):
    from nvyr.config_scripts import firewall

    configuration = {'firewall': {'global-options': {'connection-tracking': {'logging': options, 'events': events}}}}
    with pytest.raises(ValidationError, match=message):
        firewall.verify(configuration, firewall_context(configuration, {}, 'firewall', ('firewall',), previous_effective={}))


def test_conntrack_protocol_selection_cannot_be_silently_truncated():
    from nvyr.config_scripts import firewall
    from nvyr.helpers.validators import IP_PROTOCOLS

    options = {'event': ['new'], 'filter': {'protocol': sorted(IP_PROTOCOLS)}}
    configuration = {'firewall': {'global-options': {'connection-tracking': {'logging': options}}}}
    with pytest.raises(ValidationError, match='224-character limit'):
        firewall.verify(configuration, firewall_context(configuration, {}, 'firewall', ('firewall',), previous_effective={}))


def test_nflog_identifiers_are_stable_and_do_not_reuse_deleted_groups():
    configuration = {'firewall': {'group': {'log-group': {'NEW': {}, 'KEPT': {}}}}}
    previous = {'normal:KEPT': 4, 'normal:DELETED': 1}
    allocated = logging_runtime.identities(configuration, previous)

    assert allocated['normal:KEPT'] == 4
    assert allocated['normal:DELETED'] == 1
    assert len(set(allocated.values())) == 3
    assert allocated['normal:NEW'] not in previous.values()
    assert previous == {'normal:KEPT': 4, 'normal:DELETED': 1}


def test_group_generation_and_verification(tmp_path):
    tree = {'firewall': {'group': {'log-group': {'DROPS': {'snaplen': '128', 'queue-threshold': '2'}}},
                         'ipv4': {'input': {'filter': {'rule': {
                             '10': {'action': 'drop', 'log': {'group': 'DROPS'}}}}}}}}
    text = render(tree, state_directory=tmp_path)
    assert 'log prefix "[ipv4-INP-filter-10-D]" group 1 snaplen 128 queue-threshold 2' in text
    assert '$log_' not in text

    rule = tree['firewall']['ipv4']['input']['filter']['rule']['10']
    rule['log']['level'] = 'warn'
    with pytest.raises(ValidationError, match='cannot be combined'):
        render(tree)
    rule['log'] = {'group': 'UNKNOWN'}
    with pytest.raises(ValidationError, match='not configured'):
        render(tree)


def test_group_change_rebuilds_consuming_named_chain_and_nested_callers():
    before = {'firewall': {'group': {'log-group': {'TEST': {}}}, 'ipv4': {
        'input': {'filter': {'rule': {'1': {'action': 'jump', 'jump-target': 'OUTER'}}}},
        'name': {'OUTER': {'rule': {'1': {'action': 'jump', 'jump-target': 'INNER'}}},
                 'INNER': {'rule': {'10': {'action': 'accept', 'log': {'group': 'TEST'}}}}}}}}
    after = deepcopy(before)
    after['firewall']['group']['log-group']['TEST']['snaplen'] = '512'
    context = firewall_context(after, before, 'firewall', ('firewall',), previous_effective=before)
    plan = nftables_lifecycle.plan(context, None)

    assert {('chain', 'ipv4_name_INNER'), ('chain', 'ipv4_name_OUTER'),
            ('chain', 'ipv4_input'), ('chain', 'input')} <= plan['rebuild']


def test_rule_scope_is_exact_across_family_hook_stage_and_rule_number(tmp_path):
    directory = tmp_path / 'firewall'
    directory.mkdir()
    lines = ['[ipv4-INP-filter-10-A] wanted', '[ipv6-INP-filter-10-A] wrong family',
             '[ipv4-OUT-filter-10-A] wrong hook', '[ipv4-INP-filter-100-A] wrong rule',
             '[ipv4-INP-filter-default-D] default', '[ipv4-name_INPUT-10-A] named']
    (directory / 'default.log').write_text('\n'.join(lines) + '\n')
    (directory / 'group-TEST.log').write_text('[ipv4-INP-filter-10-D] wanted group\n')
    paths, pattern = log_reader.select('firewall', root=tmp_path, family='ipv4',
                                       hook='input', stage='filter', rule='10')

    result = [line for _, line in log_reader.records(paths, pattern)]
    assert result == ['[ipv4-INP-filter-10-A] wanted\n', '[ipv4-INP-filter-10-D] wanted group\n']


def test_follow_keeps_partial_lines_and_continues_after_rotation(tmp_path):
    path = tmp_path / 'system.log'
    path.write_text('first\npart')
    step = 0

    def tick(_):
        nonlocal step
        step += 1
        if step == 1:
            with path.open('a') as stream:
                stream.write('ial\n')
        elif step == 2:
            path.rename(tmp_path / 'system.log.1')
            path.write_text('rotated\n')
        elif step > 5:
            raise AssertionError('Follower did not reopen the rotated file')

    stream = log_reader.records(lambda: [path], follow=True, sleep=tick)
    try:
        assert next(stream)[1] == 'first\n'
        assert next(stream)[1] == 'partial\n'
        assert next(stream)[1] == 'rotated\n'
    finally:
        stream.close()


def test_reader_rejects_paths_and_symlinks(tmp_path):
    with pytest.raises(OperationalError, match='identifier'):
        log_reader.select('container', root=tmp_path, name='../secrets')
    (tmp_path / 'system.log').symlink_to('/etc/passwd')
    paths, pattern = log_reader.select('system', root=tmp_path)
    with pytest.raises(OSError):
        list(log_reader.records(paths, pattern))


def test_conntrack_log_is_selected_independently(tmp_path):
    (tmp_path / 'conntrack.log').write_text('connection event\n')
    (tmp_path / 'system.log').write_text('unrelated service\n')
    paths, pattern = log_reader.select('conntrack', root=tmp_path)
    assert [line for _, line in log_reader.records(paths, pattern)] == ['connection event\n']


def test_container_logs_exclude_host_service_activity(tmp_path):
    folder = tmp_path / 'containers'
    folder.mkdir()
    (folder / '444e53.service.log').write_text('Started DNS service\n')
    (folder / 'DNS.log').write_text('2026-10-27T12:00:00Z stdout F application ready\n')

    paths, pattern = log_reader.select('container', root=tmp_path, name='DNS')
    output = [log_reader.container_line(line) for _, line in log_reader.records(paths, pattern)]
    assert output == ['2026-10-27T12:00:00Z stdout: application ready\n']


def test_rotation_and_service_thresholds_are_global():
    configuration = {'system': {'logging': {'level': 'warn', 'service': {'bgp': {'level': 'debug'}},
                                           'rotation': {'size': '64m', 'count': '7'}}}}
    files = logging_formatters.render(configuration['system']['logging'])
    collector = files['rsyslog']
    assert 'if $syslogseverity > 7 then stop\n    set $.source = "bgp"' in collector
    assert 'if $syslogseverity > 4 then stop\n    set $.source = "ntp"' in collector
    rotation = files['logrotate']
    assert 'size 64M' in rotation and 'rotate 7' in rotation
    assert 'copytruncate' not in rotation
    assert '/usr/bin/nvyr-logging reopen' in rotation


def test_container_log_path_preserves_native_command_and_startup_identity():
    text = container_unit('DNS', {}, 'alpine')
    assert 'LogDriver=k8s-file' in text
    assert 'LogOpt=path=/var/log/nvyr/containers/DNS.log' in text
    assert 'SyslogIdentifier=nvyr-container-444e53' in text
    assert '\nExec=' not in text


def test_frr_logging_ownership_preserves_static_and_bgp():
    original = 'log syslog informational\nip route 192.0.2.0/24 Null0\nrouter bgp 65000\n bgp router-id 192.0.2.1\nend\n'
    adapter = logging_runtime.FrrLogging()
    desired = {'global': ['log syslog']}
    result = adapter.replace(original, desired)
    assert 'ip route 192.0.2.0/24 Null0' in result
    assert 'router bgp 65000\n bgp router-id 192.0.2.1' in result
    assert adapter.select(result, ['global']) == desired


def test_logging_empty_output_is_readable(monkeypatch, tmp_path, capsys):
    original = log_reader.select
    monkeypatch.setattr(log_reader, 'select', lambda *args, **kwargs: original(*args, root=tmp_path, **kwargs))
    logs.show('system')
    assert capsys.readouterr().out == 'No matching log entries.\n'


def test_operational_scopes_and_follow_dispatch():
    # Exact scopes are finite reads unless follow is explicitly requested.
    schema = Schema.bundled('operational')
    from nvyr.lexer import lex
    cursor = schema.operational(lex('show log firewall ipv4 input filter rule 10'))
    assert cursor.node['command']['argv'][-2:] == ['--rule', '@8']
    followed = schema.operational(lex('show log firewall ipv6 output raw rule 10 follow'))
    assert followed.node['command']['argv'][-1] == '--follow'
    assert followed.node['command']['stream'] is True


def test_only_follow_log_commands_stream():
    """Every finite log scope must remain available to output modifiers."""
    schema = Schema.bundled('operational')
    pending = [schema.root['children']['show']['children']['log']]
    while pending:
        node = pending.pop()
        command = node.get('command')
        if command:
            assert bool(command.get('stream')) == ('--follow' in command['argv']), command['argv']

        pending.extend(node.get('children', {}).values())


@pytest.mark.parametrize('configuration_mode', [False, True])
@pytest.mark.parametrize('scope', ['', 'system', 'conntrack', 'container ntopng', 'task ispcheck',
                                 'firewall ipv4 input filter rule 10', 'nat66 source rule 10'])
def test_log_output_modifiers(controller, session, monkeypatch, configuration_mode, scope):
    calls = []
    output = 'ispcheck: upstream down\nconfigd: commit complete\nispcheck: upstream restored\n'
    monkeypatch.setattr('nvyr.controller.cmd', lambda argv, **kwargs: calls.append(argv) or output)
    line = 'show log ' + scope
    active_session = session if configuration_mode else None
    if configuration_mode:
        line = 'run ' + line

    result = controller.execute(line + ' | match isp | no-more', active_session)
    assert result['text'] == 'ispcheck: upstream down\nispcheck: upstream restored\n'
    assert 'event' not in result
    assert len(calls) == 1

    result = controller.execute(line + ' | match isp | count', active_session)
    assert result['text'] == '2\n'


def test_operator_dispatches_exact_log_scope_in_both_cli_modes(controller, session):
    """Following logs keeps the existing privileged stream boundary."""
    from nvyr.helpers import access

    token = access.role.set('read-only')
    try:
        line = 'show log firewall ipv4 input filter rule 10 follow'
        expected = ['logs.nvyr.op', 'show', 'firewall', '--family', 'ipv4',
                    '--hook', 'input', '--stage', 'filter', '--rule', '10', '--follow']
        result = controller.execute(line)
        assert result['event'] == 'command'
        assert result['argv'] == expected
        controller.authorize_terminal(line, None)
    finally:
        access.role.reset(token)

    # Operators can read logs, but only configuration roles can enter run mode.
    result = controller.execute('run ' + line, session)
    assert result['argv'] == expected
    controller.authorize_terminal('run ' + line, session)


def test_named_chain_and_nat_scopes_keep_distinct_prefixes(tmp_path):
    directory = tmp_path / 'firewall'
    directory.mkdir()
    (directory / 'default.log').write_text(
        '[ipv4-name_LAN-10-D] named\n'
        '[ipv4-name_LAN_EXTRA-10-D] another chain\n'
        '[ipv6-PRE-10-D] destination nat66\n'
        '[ipv4-PRE-10-D] destination nat\n'
        '[ipv4-POST-10-S] source nat\n'
        '[ipv4-PRE-100-D] another rule\n')

    paths, pattern = log_reader.select('firewall', root=tmp_path, family='ipv4', chain='LAN', rule='10')
    assert [line for _, line in log_reader.records(paths, pattern)] == ['[ipv4-name_LAN-10-D] named\n']

    paths, pattern = log_reader.select('nat', root=tmp_path, direction='destination', rule='10')
    assert [line for _, line in log_reader.records(paths, pattern)] == ['[ipv4-PRE-10-D] destination nat\n']

    paths, pattern = log_reader.select('nat66', root=tmp_path, direction='destination', rule='10')
    assert [line for _, line in log_reader.records(paths, pattern)] == ['[ipv6-PRE-10-D] destination nat66\n']


def test_group_collectors_start_without_global_logging_configuration(tmp_path, monkeypatch):
    """A log group alone starts a subscriber before its rules can be installed."""
    configuration = {'firewall': {'group': {'log-group': {'TEST': {}}}}}
    commands = []
    ready = []
    monkeypatch.setattr(logging_runtime, 'RUNTIME', tmp_path)
    monkeypatch.setattr(logging_runtime, '_directories', lambda: None)
    monkeypatch.setattr(logging_runtime, 'cmd', lambda argv: commands.append(argv))
    monkeypatch.setattr(logging_runtime, 'wait_for_group', lambda number, scope: ready.append(number) if scope is None else None)

    PREPARE_GROUPS(configuration, tmp_path)

    identifier = logging_runtime.registry(tmp_path)['normal:TEST']
    assert ready == [identifier]
    assert commands == [['systemctl', 'restart', f'nvyr-nflog@{identifier}.service']]
    assert (tmp_path / f'nflog-{identifier}.conf').is_file()


def test_conntrack_collector_preserves_unchanged_subscription_and_removes_cleanly(tmp_path, monkeypatch):
    commands = []
    masks = []
    monkeypatch.setattr(logging_runtime, 'RUNTIME', tmp_path)
    monkeypatch.setattr(logging_runtime, '_directories', lambda: None)
    monkeypatch.setattr(logging_runtime, 'cmd', lambda argv: commands.append(argv))
    monkeypatch.setattr(logging_runtime, 'wait_for_conntrack', lambda mask, scope: masks.append(mask) if scope is None else None)
    prepared = {'contents': 'event_mask=5\n', 'mask': 5}

    APPLY_CONNTRACK(prepared)
    APPLY_CONNTRACK(prepared)
    APPLY_CONNTRACK({'contents': 'event_mask=4\n', 'mask': 4})
    APPLY_CONNTRACK(None)

    assert [command[1] for command in commands] == ['restart', 'start', 'restart', 'stop']
    assert masks == [5, 5, 4]
    assert not (tmp_path / 'conntrack.conf').exists()


def test_conntrack_readiness_requires_our_pid_and_every_requested_event(tmp_path, monkeypatch):
    status = tmp_path / 'netlink'
    status.write_text('sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n0 12 123 00000001 0 0 0 2 0 99\n')
    monkeypatch.setattr(logging_runtime, 'NETLINK_STATUS', status)
    monkeypatch.setattr(logging_runtime, 'cmd', lambda argv: '123\n')
    clock = iter((0, 0, 4))
    monkeypatch.setattr(logging_runtime.time, 'monotonic', lambda: next(clock))
    monkeypatch.setattr(logging_runtime.time, 'sleep', lambda _: None)
    with pytest.raises(RouterError, match='did not subscribe'):
        logging_runtime.wait_for_conntrack(5)

    status.write_text('sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n0 12 123 00000005 0 0 0 2 0 99\n')
    monkeypatch.setattr(logging_runtime.time, 'monotonic', lambda: 0)
    logging_runtime.wait_for_conntrack(5)


def test_readiness_requires_the_collectors_kernel_subscription(tmp_path, monkeypatch):
    """Another process binding the same group must not count as our readiness."""
    path = tmp_path / 'nfnetlink_log'
    path.write_text('1 99 0 2 65531 100 1\n')
    monkeypatch.setattr(logging_runtime, 'NFLOG_STATUS', path)
    monkeypatch.setattr(logging_runtime, 'cmd', lambda argv: '123\n')
    clock = iter((0, 0, 4))
    monkeypatch.setattr(logging_runtime.time, 'monotonic', lambda: next(clock))
    monkeypatch.setattr(logging_runtime.time, 'sleep', lambda duration: None)

    with pytest.raises(RouterError, match='did not bind'):
        logging_runtime.wait_for_group(1)

    path.write_text('1 123 0 2 65531 100 1\n')
    monkeypatch.setattr(logging_runtime.time, 'monotonic', lambda: 0)
    logging_runtime.wait_for_group(1)


def test_failed_logging_apply_restores_previous_collector_configuration(monkeypatch, tmp_path):
    from nvyr.helpers import frr_reload

    previous = {'system': {'logging': {'level': 'warn'}}}
    desired = {'system': {'logging': {'level': 'debug'}}}
    installed = []
    monkeypatch.setattr(logging_runtime, 'install', installed.append)

    def reject(*args, **kwargs):
        raise RouterError('FRR reload failed')

    prepared = logging_script.generate(logging_script.get_config(SimpleNamespace(
        effective=desired, previous_effective=previous)), None)
    monkeypatch.setattr(frr_reload.manager, 'apply', reject)

    with pytest.raises(RouterError, match='previous configuration restored'):
        logging_script.apply(prepared, SimpleNamespace(state_directory=tmp_path))

    assert installed == [prepared['files'], prepared['previous_files']]


def test_logging_lifecycle_prepares_files_before_apply(monkeypatch, tmp_path):
    from nvyr.helpers import frr_reload
    from nvyr.tree import ReadOnlyTree

    context = SimpleNamespace(
        effective=ReadOnlyTree({'system': {'logging': {'level': 'debug'}}, 'interfaces': {'dummy': {}}}),
        previous_effective=ReadOnlyTree({'system': {'logging': {'level': 'warn'}}}),
        state_directory=tmp_path,
    )
    configuration = logging_script.get_config(context)
    assert set(configuration) == {'logging', 'previous'}
    logging_script.verify(configuration, context)
    prepared = logging_script.generate(configuration, context)
    original = deepcopy(prepared)
    installed = []
    contributions = []

    def unexpected_render(*args, **kwargs):
        pytest.fail('apply must consume already-rendered files')

    monkeypatch.setattr(logging_formatters, 'render', unexpected_render)
    monkeypatch.setattr(logging_runtime, 'install', installed.append)
    monkeypatch.setattr(frr_reload.manager, 'apply', lambda *args, **kwargs: contributions.append(args))

    logging_script.apply(prepared, SimpleNamespace(state_directory=tmp_path))

    assert installed == [prepared['files']]
    assert contributions == [('logging', {'global': ['log syslog']}, tmp_path)]
    assert prepared == original
    assert '$syslogseverity > 7' in prepared['files']['rsyslog']
    assert '$syslogseverity > 4' in prepared['previous_files']['rsyslog']


def test_logging_rejects_empty_service_override():
    with pytest.raises(ValidationError, match='system logging service bgp: level is required'):
        logging_script.verify({'logging': {'options': {'service': {'bgp': {}}}}}, None)


@pytest.mark.parametrize('remote, error', [
    ({'source': ['firewall']}, 'address is required'),
    ({'address': '192.0.2.1', 'tls': {'server-name': 'log.example'}}, 'require transport tls'),
    ({'address': '192.0.2.1', 'transport': 'tls', 'tls': {'ca-certificate': '/no/log/ca'}}, 'PEM file'),
])
def test_remote_configuration_errors(remote, error):
    with pytest.raises(ValidationError, match=error):
        logging_script.verify({'logging': {'options': {'remote': {'CENTRAL': remote}}}}, None)


def test_collector_defaults_and_selected_sources():
    def render(**remote):
        return logging_formatters.render({'remote': {'CENTRAL': {'address': '192.0.2.1', **remote}}},
                                         namespaces=['BLUE'], accounts={'apps': {'uid': '60100'}})

    everything = render()
    assert 'port="514"' in everything['rsyslog'] and 'protocol="tcp"' in everything['rsyslog']
    assert '/var/log/nvyr/firewall/svrf-424c5545-group-*.log' in everything['file_inputs']
    assert list(everything['readers']) == [60100]
    filtered = render(transport='tls', source=['bgp', 'ssh'])
    assert not filtered['file_inputs'] and not filtered['readers']
    assert 'port="6514"' in filtered['rsyslog']
    assert 'StreamDriverPermittedPeers="192.0.2.1"' in filtered['rsyslog']
    assert 'StreamDriver.CAFile="/etc/ssl/certs/ca-certificates.crt"' in filtered['rsyslog']


def test_disabling_file_source_resets_only_its_cursor(tmp_path, monkeypatch):
    monkeypatch.setattr(logging_runtime, 'STATE', tmp_path)
    directory = tmp_path / 'remote-inputs'
    directory.mkdir()
    for name in ('firewall/group-TEST', 'conntrack'):
        (directory / ('imfile-state:' + name.split('/')[-1])).write_text(
            json.dumps({'filename': '/var/log/nvyr/' + name + '.log'}))
    logging_runtime.forget_disabled_inputs(['/var/log/nvyr/firewall/group-*.log'])
    assert [p.name for p in directory.iterdir()] == ['imfile-state:group-TEST']


def test_logging_install_validates_before_replacing_files(monkeypatch, tmp_path):
    files = logging_formatters.render({'level': 'debug'})
    collector = tmp_path / 'rsyslog.conf'
    rotation = tmp_path / 'logrotate.conf'
    collector.write_text('old collector')
    rotation.write_text('old rotation')
    commands = []

    def reject(command):
        commands.append(command)
        raise RouterError('Invalid collector configuration')

    monkeypatch.setattr(logging_runtime, 'RUNTIME', tmp_path)
    monkeypatch.setattr(logging_runtime, '_directories', lambda: None)
    monkeypatch.setattr(logging_runtime, 'cmd', reject)

    with pytest.raises(RouterError, match='Invalid collector configuration'):
        INSTALL_LOGGING(files)

    assert commands == [['rsyslogd', '-N1', '-f', str(tmp_path / 'rsyslog.check.conf')]]
    assert collector.read_text() == 'old collector'
    assert rotation.read_text() == 'old rotation'


def test_logging_install_avoids_restart_for_rotation_only_change(monkeypatch, tmp_path):
    initial = logging_formatters.render({})
    (tmp_path / 'rsyslog.conf').write_text(initial['rsyslog'])
    files = logging_formatters.render({'rotation': {'count': '20'}})
    commands = []
    monkeypatch.setattr(logging_runtime, 'RUNTIME', tmp_path)
    monkeypatch.setattr(logging_runtime, '_directories', lambda: None)
    monkeypatch.setattr(logging_runtime, 'cmd', commands.append)

    INSTALL_LOGGING(files)

    assert commands[-1] == ['systemctl', 'start', 'rsyslog.service']
    assert (tmp_path / 'logrotate.conf').read_text() == files['logrotate']


def test_logging_reports_failed_restoration(monkeypatch, tmp_path):
    prepared = logging_script.generate({'logging': {'options': {'level': 'debug'}}, 'previous': {'options': {}}}, None)
    attempts = []

    def reject(files):
        attempts.append(files)
        raise RouterError('collector unavailable')

    monkeypatch.setattr(logging_runtime, 'install', reject)

    with pytest.raises(RouterError, match='restoration failed: collector unavailable'):
        logging_script.apply(prepared, SimpleNamespace(state_directory=tmp_path))

    assert attempts == [prepared['files'], prepared['previous_files']]


def test_logging_boot_preparation_uses_default_templates(monkeypatch):
    import sys

    installed = []
    monkeypatch.setattr(sys, 'argv', ['nvyr-logging', 'prepare'])
    monkeypatch.setattr(logging_runtime, 'install', lambda files, **kwargs: installed.append((files, kwargs)))

    logging_runtime.main()

    assert installed == [(logging_formatters.render({}), {'activate': False})]


def test_rotation_reopens_other_writers_even_when_one_fails(monkeypatch):
    calls = []

    def run(argv):
        calls.append(argv)
        if argv[-1] == 'rsyslog.service':
            raise RouterError('rsyslog is not running')
        if argv[1] == 'list-units':
            return 'nvyr-nflog@1.service loaded active running NFLOG\n'
        return ''

    monkeypatch.setattr(logging_runtime, 'cmd', run)
    monkeypatch.setattr(logging_runtime, 'reopen_containers', lambda: calls.append('containers'))
    with pytest.raises(RouterError, match='rsyslog is not running'):
        logging_runtime.reopen()
    assert calls[-2][-1] == 'nvyr-nflog@1.service'
    assert calls[-1] == 'containers'


def test_container_rotation_uses_native_conmon_control_fifo(tmp_path, monkeypatch):
    """Only the managed running container's configured log gets reopened."""
    fifo = tmp_path / 'ctl'
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    monkeypatch.setattr(logging_runtime, 'LOGS', tmp_path)

    def run(argv):
        if argv[1] == 'ps':
            return json.dumps([{'Id': 'abc'}])
        return json.dumps([{'Name': 'DNS', 'StaticDir': str(tmp_path),
                            'HostConfig': {'LogConfig': {'Path': str(tmp_path / 'containers' / 'DNS.log')}},
                            'State': {'Running': True}}])

    try:
        logging_runtime.reopen_containers(run)
        assert os.read(reader, 1024) == b'2 0 0\n'
    finally:
        os.close(reader)


def test_rendered_nflog_groups_retain_registry_ids(tmp_path):
    tree = {'firewall': {'group': {'log-group': {'TEST': {}}}, 'ipv4': {'input': {'filter': {
        'rule': {'10': {'action': 'accept', 'log': {'group': 'TEST'}}}}}}}}
    state = tmp_path / 'logging'
    state.mkdir()
    registry = state / 'groups.json'
    original = json.dumps({'normal:TEST': 37})
    registry.write_text(original)

    text = render(tree, state_directory=tmp_path)

    assert 'group 37 snaplen 65535 queue-threshold 1' in text
    assert registry.read_text() == original
