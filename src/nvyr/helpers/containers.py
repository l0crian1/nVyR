"""Host-worker transport and locking for container lifecycle and operations."""

import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import uuid

from nvyr.errors import RecoveryError, RouterError, Warning
from nvyr.helpers import container_accounts as scopes, container_config as config, filesystem
from nvyr.helpers.process import cmd as host_output
from nvyr.helpers.process import cmd, rc_cmd
from nvyr.helpers.template import write
from nvyr.render import json_text


def worker_command(*arguments, terminal=False, account=None):
    return ['systemd-run', '--quiet', '--wait', '--pty' if terminal else '--pipe', '--collect', '--service-type=exec',
            '--unit=nvyr-container-worker-' + uuid.uuid4().hex,
            '--property=UMask=0077', '/usr/bin/python3', '-I', '-m', 'nvyr.helpers.containers', *(['--account', account] if account else []), *arguments]


def run_apply(payload, *, recovery=False, report=print):
    """Send prepared application data; worker diagnostics alone reach the terminal."""
    try:
        filesystem.protected_directory(config.RUNTIME)
        with tempfile.TemporaryDirectory(dir=config.RUNTIME, prefix='request-') as folder:
            request = Path(folder) / 'request.json'
            write(request, json_text(payload))

            try:
                status, output = rc_cmd(worker_command('apply', str(request)), timeout=None)
            except RouterError as error:
                raise RecoveryError(f'Cannot confirm container worker completion: {error}') from error

            for line in output.splitlines():
                if line.startswith('Warning: '):
                    report(Warning(line.removeprefix('Warning: ')))
                elif line.strip():
                    report(line)
            if status:
                if status != 1:
                    raise RecoveryError(output.strip() or 'Container rollback failed')
                raise RouterError(output.strip() or 'Container apply failed')
    except (RouterError, OSError, ValueError) as error:
        if not recovery:
            raise
        report(f'Container recovery failed; configd remains available: {error}')
    return None


def image_accounts(image):
    """Read image account databases without executing its entrypoint or programs."""
    root = cmd(['podman', 'image', 'mount', image]).strip()
    try:
        accounts = {}
        for kind, filename in (('user', 'etc/passwd'), ('group', 'etc/group')):
            try:
                contents = filesystem.read_text(root, filename)
            except FileNotFoundError:
                contents = ''
            accounts[kind] = {}
            for line in contents.splitlines():
                fields = line.split(':')
                if len(fields) >= 3 and fields[2].isascii() and fields[2].isdigit():
                    identifier = int(fields[2])
                    if identifier <= 4294967294:
                        accounts[kind][fields[0]] = identifier
        return accounts
    finally:
        cmd(['podman', 'image', 'unmount', image])


def main():
    from nvyr.config_scripts import container
    from nvyr.helpers import container_operations, container_secrets
    from nvyr.helpers.container_routes import route_view
    from nvyr.op_scripts import containers as operations

    os.umask(0o077)
    try:
        filesystem.protected_directory(config.RUNTIME)
        arguments = sys.argv[1:]
        if arguments[:1] == ['--account']:
            owner = scopes.identify(arguments[1])
            scopes.current.set(owner)
            del sys.argv[1:3]
            store_query = sys.argv[1] == 'secrets' or (sys.argv[1] == 'view' and json.loads(sys.argv[2])['view'] == 'images')
            if store_query and not (owner.directory / 'storage.conf').is_file():
                if owner.directory.exists():
                    # A retained store has its data before the first user manager starts on a new image.
                    with (config.RUNTIME / 'lock').open('a') as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                        scopes.setup(owner)
                elif sys.argv[1] == 'secrets':
                    print('No secrets installed.')
                    return
                else:
                    print(container_operations.output_view('images', [], raw=json.loads(sys.argv[2]).get('raw', False)), end='')
                    return
        elif arguments[:1] in (['restart'], ['restart-pod'], ['update-container'], ['connect'], ['routes']):
            if arguments[0] in ('connect', 'routes'):
                details = json.loads(arguments[1])
                name, kind = details['name'], 'pod' if details.get('pod') else 'name'
            else:
                name, kind = arguments[1], 'pod' if arguments[0] == 'restart-pod' else 'name'
            account = config.service_owner(container_operations.configured_state()['configuration'], kind, name)
            if account:
                scopes.current.set(scopes.identify(account))
        if len(sys.argv) == 3 and sys.argv[1] == 'view':
            print(container_operations.show(container_operations.observations(), **json.loads(sys.argv[2])), end='')
            return
        if sys.argv[1:] == ['secret-names']:
            print(scopes.cmd(['podman', 'secret', 'ls', '--format', '{{.Name}}']), end='')
            return
        if sys.argv[1:] == ['secrets']:
            print(container_secrets.listing(container_operations.configured_state()['configuration']))
            return
        if sys.argv[1:] == ['images']:
            print(scopes.cmd(['podman', 'images', '--format=json']), end='')
            return
        if len(sys.argv) == 4 and sys.argv[1] in ('image-metadata', 'accounts'):
            owner = scopes.identify(sys.argv[3])
            with (config.RUNTIME / 'lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                scopes.setup(owner)
            if sys.argv[1] == 'image-metadata':
                print(host_output(owner.command(['podman', 'image', 'inspect', '--', sys.argv[2]])))
            else:
                print(host_output(owner.command(['podman', 'unshare', '/usr/bin/python3', '-I', '-c',
                    'from nvyr.helpers.containers import image_accounts; import json,sys; print(json.dumps(image_accounts(sys.argv[1])))',
                    sys.argv[2]])))
            return
        if len(sys.argv) == 3 and sys.argv[1] == 'accounts':
            print(json.dumps(image_accounts(sys.argv[2])))
            return
        if len(sys.argv) == 3 and sys.argv[1] == 'routes':
            print(route_view(container_operations.read_output, **json.loads(sys.argv[2])), end='')
            return
        if len(sys.argv) == 3 and sys.argv[1] == 'connect':
            # Resolve an immutable ID; an interactive shell must not hold the apply lock.
            arguments = container_operations.connect_command(container_operations.observations(), **json.loads(sys.argv[2]))
            arguments = scopes.argv(arguments)
            os.execvp(arguments[0], arguments)

        with (config.RUNTIME / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            operation, value = sys.argv[1:3]
            if scopes.current.get() and operation in ('add', 'update', 'add-secret', 'update-secret', 'update-container'):
                scopes.setup(scopes.current.get())
            if operation == 'retire-account':
                owner = scopes.identify(value)
                with scopes.selected(owner):
                    changed = container.read_state()['objects']
                    if any(changed.values()):
                        container.remove_quadlets(changed, recovery=True)
                        for network in changed.get('network', ()):
                            if container.owned('network', network):
                                scopes.cmd(['podman', 'network', 'rm', network])
                    # The pause process holds the rootless user namespace even after workloads exit.
                    scopes.cmd(['podman', 'system', 'migrate'], timeout=90)
                    host_output(['loginctl', 'disable-linger', owner.name])
                    host_output(['systemctl', 'stop', f'user@{owner.uid}.service'])
                    container.state_path().unlink(missing_ok=True)
                    container.state_path().with_suffix('.pending.json').unlink(missing_ok=True)
            elif operation == 'apply':
                filesystem.protected_directory(container.STATE.parent)
                filesystem.protected_directory(config.VOLUME_ROOT)
                container.apply(json.loads(Path(value).read_text()))
            elif operation in ('add', 'update'):
                operations._pull(value)
            elif operation == 'update-container':
                section = container_operations.configured_state()['configuration'].get('name', {}).get(value)
                if section is None:
                    raise RouterError(f'Container {value} is not configured')
                operations._pull(section['image'], name=value)
            elif operation in ('add-secret', 'update-secret', 'delete-secret'):
                container_secrets.manage(operation, value, sys.argv[3:])
            elif operation == 'remove':
                operations._remove(value)
            elif operation == 'restart':
                operations._restart(value)
            elif operation == 'restart-pod':
                operations._restart_pod(value)
            else:
                raise RouterError('Unknown container operation')
    except RecoveryError as error:
        print(error, file=sys.stderr)
        raise SystemExit(2)
    except (RouterError, OSError, ValueError) as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
