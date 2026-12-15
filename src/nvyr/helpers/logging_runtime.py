"""Install log collectors, retain NFLOG identities, and reopen rotated writers."""

import argparse
import errno
from fnmatch import fnmatchcase
import json
import logging
from logging.handlers import SysLogHandler
import os
import re
from pathlib import Path
import stat
import time

from nvyr.errors import RouterError
from nvyr.helpers import service_vrf
from nvyr.helpers import logging_formatters as formats
from nvyr.helpers.process import cmd
from nvyr.storage import atomic_json
from nvyr.tree import lookup


RUNTIME = Path('/run/nvyr-logging')
STATE = Path('/var/lib/nvyr/logging')
LOGS = Path(formats.ROOT)
NFLOG_STATUS = Path('/proc/thread-self/net/netfilter/nfnetlink_log')
NETLINK_STATUS = Path('/proc/thread-self/net/netlink')


def configure_python(identifier):
    """Preserve real Python severities when forwarding messages to the collector."""
    handler = SysLogHandler(address='/dev/log')
    handler.setFormatter(logging.Formatter(identifier + ': %(name)s: %(message)s'))
    logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)


def groups(configuration):
    return {f'normal:{name}': options for name, options
            in lookup(configuration, ('firewall', 'group', 'log-group'), {}).items()}


def identities(configuration, previous):
    """Never recycle IDs: old rules and archived records retain their identity."""
    result = dict(previous)
    used = set(result.values())
    available = iter(number for number in range(1, 65536) if number not in used)
    for name in sorted(groups(configuration)):
        if name not in result:
            try:
                result[name] = next(available)
            except StopIteration as error:
                raise RouterError('NFLOG group identifiers are exhausted.') from error
    return result


def registry(state=STATE):
    path = Path(state) / 'groups.json'
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise RouterError(f'Cannot read persistent NFLOG identifier registry: {error}') from error
    if (not isinstance(value, dict) or any(not isinstance(key, str) or type(number) is not int
                                         or not 1 <= number <= 65535 for key, number in value.items())
            or len(set(value.values())) != len(value)):
        raise RouterError('Invalid persistent NFLOG identifier registry.')
    return value


def runtime(namespace):
    return RUNTIME / ('service-' + service_vrf.identifier(namespace)) if namespace else RUNTIME


def collector_unit(kind, namespace):
    if namespace:
        return f'nvyr-service-log@{service_vrf.identifier(namespace)}-{kind}.service'
    if kind == 'conntrack':
        return 'nvyr-conntrack-log.service'
    return f"nvyr-nflog@{kind.removeprefix('nflog-')}.service"


def group_path(key, namespace=None):
    _, name = key.split(':', 1)
    prefix = f'svrf-{service_vrf.identifier(namespace)}-' if namespace else ''
    return LOGS / 'firewall' / (prefix + 'group-' + name + '.log')


def nft_groups(configuration, state=STATE, scope='normal'):
    """Resolve stable NFLOG numbers for the renderer without changing the registry."""
    names = identities(configuration, registry(state))
    result = {}
    for key, options in groups(configuration).items():
        area, name = key.split(':', 1)
        if area != scope:
            continue
        result[name] = {
            'id': names[key],
            'snaplen': options.get('snaplen', '65535'),
            'queue-threshold': options.get('queue-threshold', '1'),
        }
    return result


def _directories():
    RUNTIME.mkdir(mode=0o755, parents=True, exist_ok=True)
    for relative in ('', 'firewall', 'containers', 'dhcp-server', 'dhcpv6-server'):
        path = LOGS / relative
        path.mkdir(mode=0o750, parents=True, exist_ok=True)
        # All operational users may read logs; only root-owned writers may change them.
        import grp
        os.chown(path, 0, grp.getgrnam('nvyr-access').gr_gid)


def _write(path, contents):
    from nvyr.helpers.template import write
    write(path, contents, mode=0o640)


def install(files, *, activate=True):
    """Validate collector configuration before replacing active routing files."""
    _directories()
    if files['file_inputs']:
        (STATE / 'remote-inputs').mkdir(mode=0o700, parents=True, exist_ok=True)
    candidate = RUNTIME / 'rsyslog.check.conf'
    _write(candidate, files['rsyslog'])
    cmd(['rsyslogd', '-N1', '-f', str(candidate)])

    target = RUNTIME / 'rsyslog.conf'
    collector_changed = not target.exists() or target.read_text() != candidate.read_text()
    _write(RUNTIME / 'rsyslog.conf', candidate.read_text())
    _write(RUNTIME / 'logrotate.conf', files['logrotate'])

    if activate:
        cmd(['systemctl', 'restart' if collector_changed else 'start', 'rsyslog.service'])
        if collector_changed:
            forget_disabled_inputs(files['file_inputs'])
        install_account_readers(files['readers'])


def forget_disabled_inputs(patterns):
    """A source explicitly removed by the operator starts fresh when re-enabled."""
    for path in (STATE / 'remote-inputs').glob('imfile-state:*'):
        # Active inputs may atomically replace a cursor while rsyslog writes it.
        try:
            filename = json.loads(path.read_text()).get('filename')
        except (FileNotFoundError, ValueError):
            continue
        if filename and not any(fnmatchcase(filename, pattern) for pattern in patterns):
            path.unlink(missing_ok=True)


def install_account_readers(readers):
    """Read private Podman logs with their owner's permissions."""
    for path in RUNTIME.glob('account-*.conf'):
        uid = int(path.stem.removeprefix('account-'))
        if uid not in readers:
            cmd(['systemctl', 'stop', f'nvyr-log-reader@{uid}.path', f'nvyr-log-reader@{uid}.service'])
            cmd(['systemctl', 'clean', '--what=state', f'nvyr-log-reader@{uid}.service'])
            path.unlink()

    for uid, contents in readers.items():
        from nvyr.helpers.template import write
        path = RUNTIME / f'account-{uid}.conf'
        changed = path.exists() and path.read_text() != contents
        if changed or not path.exists():
            write(path, contents, mode=0o644)
        if changed:
            cmd(['systemctl', 'try-restart', f'nvyr-log-reader@{uid}.service'])
        cmd(['systemctl', 'start', f'nvyr-log-reader@{uid}.path'])


def prepare_groups(configuration, state=STATE, *, namespace=None):
    """Prepare packet consumers before committing the native firewall rules."""
    if not groups(configuration):
        return
    _directories()
    runtime(namespace).mkdir(mode=0o755, parents=True, exist_ok=True)
    names = identities(configuration, registry(state))
    atomic_json(Path(state) / 'groups.json', names)
    for key in groups(configuration):
        number = names[key]
        path = runtime(namespace) / f'nflog-{number}.conf'
        contents = formats.ulogd(number, group_path(key, namespace))
        changed = not path.exists() or path.read_text() != contents
        _write(path, contents)
        command = 'restart' if changed else 'start'
        cmd(['systemctl', command, collector_unit(f'nflog-{number}', namespace)])
        wait_for_group(number, namespace)

    # Old subscriptions remain until the consuming firewall transaction succeeds.


def wait_for_group(number, namespace=None):
    """A started process is not ready until the kernel reports its subscription."""
    unit = collector_unit(f'nflog-{number}', namespace)
    pid = cmd(['systemctl', 'show', '--property=MainPID', '--value', unit]).strip()
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if NFLOG_STATUS.exists():
            for line in NFLOG_STATUS.read_text().splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[:2] == [str(number), pid]:
                    return
        time.sleep(0.05)
    raise RouterError(f'{unit}: collector did not bind its NFLOG group')


def apply_conntrack(prepared, *, namespace=None):
    """Apply a rendered event collector; unchanged commits keep its subscription."""
    path = runtime(namespace) / 'conntrack.conf'
    unit = collector_unit('conntrack', namespace)
    if prepared is None:
        if path.exists():
            cmd(['systemctl', 'stop', unit])
            path.unlink()
        return

    _directories()
    path.parent.mkdir(parents=True, exist_ok=True)
    changed = not path.exists() or path.read_text() != prepared['contents']
    _write(path, prepared['contents'])
    cmd(['systemctl', 'restart' if changed else 'start', unit])
    wait_for_conntrack(prepared['mask'], namespace)


def wait_for_conntrack(mask, namespace=None):
    """Confirm the collector subscribed to every requested conntrack event."""
    unit = collector_unit('conntrack', namespace)
    pid = cmd(['systemctl', 'show', '--property=MainPID', '--value', unit]).strip()
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        for line in NETLINK_STATUS.read_text().splitlines()[1:]:
            fields = line.split()
            if fields[1:3] == ['12', pid] and int(fields[3], 16) & mask == mask:
                return
        time.sleep(0.05)
    raise RouterError(f'{unit}: collector did not subscribe to connection events')


class FrrLogging:
    """Own only FRR's syslog target inside the shared integrated configuration."""

    def select(self, text, scopes):
        return {'global': sorted(line for line in text.splitlines()
                                 if line == 'log syslog' or line.startswith('log syslog '))}

    def replace(self, text, desired):
        lines = [line for line in text.splitlines()
                 if line != 'log syslog' and not line.startswith('log syslog ') and line.strip() != 'end']
        return '\n'.join([*lines, *desired.get('global', []), 'end', ''])


def cleanup(configuration, state=STATE, *, scope=None, namespace=None):
    """Release removed subscriptions only after nftables has dropped references."""
    names = registry(state)
    keep = {names[key] for key in groups(configuration) if key in names}
    selected = {number for key, number in names.items() if scope is None or key.startswith(scope + ':')}
    for path in runtime(namespace).glob('nflog-*.conf'):
        number = int(path.stem.split('-')[1])
        if number in selected and number not in keep:
            cmd(['systemctl', 'stop', collector_unit(f'nflog-{number}', namespace)])
            path.unlink()


def reopen_containers(run=cmd):
    """Ask Conmon to reopen k8s-file logs without truncation or workload restart.

    Conmon's documented terminal control FIFO uses event 2 for log reopening.
    Podman reports each live OCI bundle as StaticDir; only managed containers
    with our exact log path participate in rotation.
    """
    records = json.loads(run(['podman', 'ps', '--filter', 'label=nvyr.managed=true', '--format=json']))
    if not records:
        return
    names = [record['Id'] for record in records]
    for container in json.loads(run(['podman', 'inspect', *names])):
        name = container['Name']
        expected = str(LOGS / 'containers' / (name + '.log'))
        log_config = container.get('HostConfig', {}).get('LogConfig', {})
        if log_config.get('Path') != expected or not container.get('State', {}).get('Running'):
            continue
        fifo = Path(container['StaticDir']) / 'ctl'
        try:
            descriptor = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except OSError as error:
            # The container may have exited since inspection; its next start
            # opens the new path. Other errors indicate rotation really failed.
            if error.errno in (errno.ENOENT, errno.ENXIO):
                continue
            raise
        try:
            if not stat.S_ISFIFO(os.fstat(descriptor).st_mode):
                raise RouterError(f'Container log control path is not a FIFO: {fifo}')
            os.write(descriptor, b'2 0 0\n')
        finally:
            os.close(descriptor)


def reopen():
    """Rotation never restarts routing daemons, packet collectors or workloads."""
    failures = []

    def attempt(operation):
        try:
            operation()
        except Exception as error:
            failures.append(str(error))

    # A failed writer must not prevent unrelated writers from reopening files.
    attempt(lambda: cmd(['systemctl', 'kill', '--kill-whom=main', '--signal=HUP', 'rsyslog.service']))

    def reopen_packet_logs():
        units = cmd(['systemctl', 'list-units', '--state=running', '--no-legend', '--plain',
                     'nvyr-nflog@*.service', 'nvyr-conntrack-log.service', 'nvyr-service-log@*.service'])
        for line in units.splitlines():
            unit = line.split()[0]
            attempt(lambda: cmd(['systemctl', 'kill', '--kill-whom=main', '--signal=HUP', unit]))

    attempt(reopen_packet_logs)
    attempt(reopen_containers)
    if failures:
        raise RouterError('Log reopening failed: ' + '; '.join(failures))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['prepare', 'reopen', 'collector'])
    parser.add_argument('instance', nargs='?')
    args = parser.parse_args()
    operation = args.operation
    if operation == 'collector':
        match = re.fullmatch(r'([0-9a-f]{2,30})-(conntrack|nflog-[1-9][0-9]{0,4})', args.instance or '')
        if not match or len(match[1]) % 2:
            parser.error('Invalid service VRF collector instance')
        name = bytes.fromhex(match[1]).decode('ascii')
        base = runtime(name) / match[2]
        with service_vrf.enter(name):
            os.execv('/usr/sbin/ulogd', ['ulogd', '-c', str(base.with_suffix('.conf')), '-p', str(base.with_suffix('.pid'))])
    elif operation == 'prepare':
        install(formats.render({}), activate=False)
    else:
        reopen()
