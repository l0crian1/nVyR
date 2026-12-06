"""Manage rootful Podman secrets. Only names and attachments enter configuration."""

import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

from tabulate import tabulate

from nvyr.errors import RouterError
from nvyr.helpers import container_accounts, container_config
from nvyr.helpers.container_operations import configured_state
from nvyr.helpers.container_accounts import argv, cmd
from nvyr.helpers.validators import container_secret_name


LIMIT = 512000  # Podman requires a nonempty payload strictly smaller than this.


def consumers(configuration):
    owner = container_accounts.current.get()
    configuration = container_config.by_owner(configuration, owner.name if owner else None)
    references = {}
    for container, section in configuration.get('name', {}).items():
        for secret in section.get('secret', {}):
            references.setdefault(secret, []).append(container)
    return references


def listing(configuration):
    output = cmd(['podman', 'secret', 'ls', '--format', '{{.Name}} {{.Driver}}'])
    drivers = dict(line.rsplit(maxsplit=1) for line in output.splitlines())
    references = consumers(configuration)
    rows = []
    for name in sorted(drivers.keys() | references.keys()):
        containers = ', '.join(sorted(references.get(name, []))) or 'None'
        rows.append((name, drivers.get(name, 'Missing'), containers))
    return tabulate(rows, headers=('Name', 'Driver', 'Containers'))


def read_file(user, filename):
    # Configd runs as root. Open the source after dropping to the authenticated
    # account, including its supplementary groups, in a dedicated host process.
    account = pwd.getpwnam(user)
    result = subprocess.run([sys.executable, '-I', '-m', 'nvyr.helpers.container_secrets', filename],
                            user=account.pw_uid, group=account.pw_gid, extra_groups=os.getgrouplist(user, account.pw_gid),
                            stdin=subprocess.DEVNULL, capture_output=True)
    if result.returncode:
        raise RouterError(result.stderr.decode(errors='replace').strip() or 'Could not read secret file')
    return result.stdout


def manage(operation, name, source):
    if not container_secret_name(name):
        raise RouterError('Invalid Podman secret name')
    names = cmd(['podman', 'secret', 'ls', '--format', '{{.Name}}']).splitlines()
    if operation != 'add-secret' and name not in names:
        raise RouterError(f'Secret {name} does not exist')
    if operation == 'delete-secret':
        used = consumers(configured_state()['configuration']).get(name)
        if used:
            raise RouterError(f'Secret {name} is configured for: {", ".join(sorted(used))}')
        cmd(['podman', 'secret', 'rm', '--', name])
        print(f'Deleted secret {name}.')
        return

    if operation == 'add-secret' and name in names:
        raise RouterError(f'Secret {name} already exists')
    value = read_file(*source) if source else sys.stdin.buffer.read(LIMIT)
    if not 0 < len(value) < LIMIT:
        raise RouterError(f'Secret must contain 1 through {LIMIT - 1} bytes')
    replace = ['--replace'] if operation == 'update-secret' else []
    result = subprocess.run(argv(['podman', 'secret', 'create', '--driver=file', *replace, '--', name, '-']),
                            input=value, stdout=subprocess.DEVNULL)
    if result.returncode:
        raise RouterError(f'Podman could not store secret {name}')
    if replace:
        print(f'Updated secret {name}. Restart its containers to use the new value.')
    else:
        print(f'Created secret {name}.')


if __name__ == '__main__':
    try:
        path = Path(sys.argv[1])
        if not path.is_absolute():
            raise ValueError('Specify an absolute path on the router')
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY), 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('Specify a regular file')
            sys.stdout.buffer.write(stream.read(LIMIT))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
