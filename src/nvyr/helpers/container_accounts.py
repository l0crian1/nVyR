"""Select the Linux identity, storage and systemd manager for Podman operations."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import json
import os
from pathlib import Path

from nvyr.errors import RouterError
from nvyr.helpers import accounts, filesystem, process
from nvyr.storage import atomic_json


STATE_DIRECTORY = Path('/var/lib/nvyr')
STORES = Path('/var/lib/nvyr-workloads')
VOLUMES = Path('/config/service-volumes')
QUADLETS = Path('/etc/containers/systemd/users')
BLOCK = 65536
current = ContextVar('podman_service_account', default=None)


@dataclass(frozen=True)
class Owner:
    name: str
    uid: int

    @property
    def directory(self):
        return STORES / str(self.uid)

    @property
    def quadlets(self):
        return QUADLETS / str(self.uid)

    @property
    def volumes(self):
        return VOLUMES / str(self.uid)

    def command(self, arguments):
        runtime = f'/run/user/{self.uid}'
        args = list(arguments)
        if args[0] in ('systemctl', 'systemd-run'):
            args.insert(1, '--user')
        return ['runuser', '-u', self.name, '--', 'env', '-i', '-C', '/', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
                'HOME=/home/' + self.name, 'USER=' + self.name, 'LOGNAME=' + self.name,
                'XDG_RUNTIME_DIR=' + runtime, 'DBUS_SESSION_BUS_ADDRESS=unix:path=' + runtime + '/bus',
                f'CONTAINERS_STORAGE_CONF={self.directory}/storage.conf', *args]


def identify(name, directory=STATE_DIRECTORY):
    record = accounts.service_reservations(directory).get(name, {})
    if not record.get('active'):
        raise RouterError(f'Unknown service account {name}')
    owner = Owner(name, record['uid'])
    user = accounts.manager.account(name)
    if user is None:
        raise RouterError(f'Linux service account {name} is missing')
    if (user.pw_uid, user.pw_gid, user.pw_shell) != (owner.uid, owner.uid, '/usr/sbin/nologin'):
        raise RouterError(f'Service account identity changed for {name}')
    return owner


@contextmanager
def selected(owner):
    token = current.set(owner)
    try:
        yield
    finally:
        current.reset(token)


def argv(arguments):
    owner = current.get()
    if owner and arguments[0] in ('podman', 'systemctl', 'systemd-run'):
        return owner.command(arguments)
    return arguments


def cmd(arguments, **options):
    return process.cmd(argv(arguments), **options)


def rc_cmd(arguments, **options):
    return process.rc_cmd(argv(arguments), **options)


def records(path):
    if not path.exists():
        return []
    ranges = []
    for line in path.read_text().splitlines():
        if line.strip() and not line.startswith('#'):
            name, start, size = line.split(':')
            ranges.append((name, int(start), int(size)))
    return ranges


def reserve_mapping(owner, directory=STATE_DIRECTORY):
    path = directory / 'login/podman-mappings.json'
    reservations = json.loads(path.read_text()) if path.exists() else {}
    sources = [records(Path('/etc') / name) for name in ('subuid', 'subgid')]
    occupied = [(start, size) for data in sources for name, start, size in data if name not in (owner.name, str(owner.uid))]
    occupied.extend((value, BLOCK) for name, value in reservations.items() if name != owner.name)
    start = reservations.get(owner.name)
    if start is None:
        start = next((first for first in range(1 << 24, (1 << 32) - BLOCK, BLOCK)
                      if all(first + BLOCK <= base or base + size <= first for base, size in occupied)), None)
    if start is None or any(start < base + size and base < start + BLOCK for base, size in occupied):
        raise RouterError(f'No free subordinate identity range for {owner.name}')
    additions = []
    for data, option in zip(sources, ('--add-subuids', '--add-subgids')):
        own = [(base, size) for name, base, size in data if name in (owner.name, str(owner.uid))]
        if own and own != [(start, BLOCK)]:
            raise RouterError(f'Unexpected subordinate mapping for {owner.name}')
        if not own:
            additions.extend([option, f'{start}-{start + BLOCK - 1}'])
    if owner.name not in reservations:
        reservations[owner.name] = start
        atomic_json(path, reservations)
    if additions:
        process.cmd(['usermod', *additions, owner.name])
    return start


def mapped_id(value, owner, base):
    if value < 0:
        return -1
    if value > BLOCK:
        raise RouterError(f'Container owner {value} exceeds the user namespace mapping')
    return owner.uid if value == 0 else base + value - 1


def protected(path, mode):
    filesystem.protected_directory(path)
    path.chmod(mode)


def setup(owner):
    """Called under the host worker lock before first use, including image pulls."""
    from nvyr.helpers.template import write

    reserve_mapping(owner)
    protected(STORES, 0o711)
    protected(owner.directory, 0o711)
    for path in (owner.directory / 'graph', owner.directory / 'images', owner.directory / 'logs'):
        path.mkdir(exist_ok=True, mode=0o700)
        os.chown(path, owner.uid, owner.uid, follow_symlinks=False)
    protected(VOLUMES, 0o711)
    # The parent is root-owned, so the account cannot replace its volume root.
    owner.volumes.mkdir(exist_ok=True, mode=0o700)
    os.chown(owner.volumes, owner.uid, owner.uid, follow_symlinks=False)
    for parent in (QUADLETS.parent, QUADLETS):
        protected(parent, 0o755)
    protected(owner.quadlets, 0o750)
    os.chown(owner.quadlets, 0, owner.uid)
    text = (f'[storage]\ndriver="overlay"\ngraphroot="{owner.directory}/graph"\n'
            f'runroot="/run/user/{owner.uid}/storage"\nimagestore="{owner.directory}/images"\n'
            '[storage.options.overlay]\nmount_program="/usr/bin/fuse-overlayfs"\n')
    write(owner.directory / 'storage.conf', text, mode=0o644)
    process.cmd(['loginctl', 'enable-linger', owner.name])
    process.cmd(['systemctl', 'start', f'user@{owner.uid}.service'])
