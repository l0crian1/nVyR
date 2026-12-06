"""Exercise timer execution, output, manual starts and overlap on one shared schedule.

Uses local commands. No traffic, external services or clock changes required.
"""

import pwd
from uuid import uuid4

from nvyr.helpers import task_schedule
from smoketests.assertions import assert_operational_output
from smoketests.support import configuration_case, wait_for


def test_scheduled_and_manual_runs(config, request):
    suffix = uuid4().hex[:8]
    shell, op = 'test-shell-' + suffix, 'test-op-' + suffix
    shell_log = task_schedule.LOGS / (task_schedule.unit('system', 'exec', shell) + '.log')
    op_log = task_schedule.LOGS / (task_schedule.unit('system', 'op', op) + '.log')

    with configuration_case(config, request, config.get_config()):
        config.set(f"set system task {shell} exec 'echo started; sleep 2; echo finished'")
        config.set(f'set system task {shell} interval 1d')
        config.set(f"set system task {op} op-command 'show uptime'")
        config.set(f'set system task {op} interval 1s')
        config.commit()

        assert_operational_output('start system task ' + shell, 'Start requested')
        wait_for(lambda: shell_log.exists() and shell_log.read_text(), lambda s: s and 'started' in s,
                 description='first shell invocation')
        assert_operational_output('start system task ' + shell, 'Start requested')
        wait_for(shell_log.read_text, lambda s: 'finished' in s, description='shell completion')
        assert shell_log.read_text().splitlines() == ['started', 'finished']
        wait_for(lambda: op_log.exists() and op_log.read_text(), bool, description='automatic operational task')
        assert_operational_output('show log task ' + shell, 'started', 'finished')
        assert_operational_output('show system tasks ' + shell, 'success')


def test_exec_service_account_for_scheduled_and_manual_runs(config, request):
    account = 'nvyr-test-scheduler'
    original = config.get_config()
    assert account not in original.get('system', {}).get('service-account', {})
    name = 'test-identity-' + uuid4().hex[:8]
    path = 'system task ' + name
    log = task_schedule.LOGS / (task_schedule.unit('system', 'exec', name) + '.log')

    with configuration_case(config, request, original):
        config.set(f'set system service-account {account}')
        config.set(f"set {path} exec 'id -u; id -g'")
        config.set(f'set {path} service-account {account}')
        config.set(f'set {path} interval 1d')
        config.commit()

        user = pwd.getpwnam(account)
        identity = [str(user.pw_uid), str(user.pw_gid)]
        assert user.pw_uid != 0 and user.pw_gid != 0
        assert_operational_output('start system task ' + name, 'Start requested')
        wait_for(lambda: log.read_text().splitlines() if log.exists() else [], lambda lines: lines == identity,
                 description='manual run with the service UID and GID')

        config.set(f'set {path} interval 1s')
        config.commit()
        wait_for(lambda: log.read_text().splitlines(), lambda lines: lines[:4] == identity * 2,
                 description='timer run with the service UID and GID')

        config.delete(f'delete {path} service-account')
        config.commit()
        wait_for(lambda: log.read_text().splitlines(), lambda lines: lines[-2:] == ['0', '0'],
                 description='timer run as root after removing the service account from the task')
