"""Copy persistent image data without modifying the source installation."""

from contextlib import contextmanager, nullcontext
from copy import deepcopy
import fcntl
import json
import os
from pathlib import Path
import re
import shutil

from nvyr.errors import RouterError
from nvyr.helpers import container_accounts, filesystem, image_upgrade
from nvyr.helpers.accounts import factory_configuration
from nvyr.helpers.container_config import RUNTIME as CONTAINER_RUNTIME, VOLUME_ROOT
from nvyr.helpers.process import cmd, rc_cmd
from nvyr.storage import atomic_json, read_saved, saved_document, unpack_saved
from nvyr.helpers.images import SAVED

WORKLOAD_IMAGES = Path('/var/lib/containers/images')
WORKLOAD_SECRETS = Path('/var/lib/containers/storage/secrets')
IMAGE_LOCAL = ('history', 'installation.json', 'state.json', 'transaction.json', 'confirmed.json', 'scheduled.json', 'snapshot.lock')
CONFIG_EXCLUDES = ('podman/storage', *('.nvyr/' + name for name in IMAGE_LOCAL))


@contextmanager
def configuration_snapshot(state):
    # Store writes take the same lock while updating durable records.
    with (Path(state)/'snapshot.lock').open('a') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def copy_directory(source, destination, *, exclude=(), vanished=None):
    destination.mkdir(parents=True, exist_ok=True)

    status, output = rc_cmd(
        ['rsync', '-aHAX', '--numeric-ids', *[f'--exclude=/{name}' for name in exclude],
         '--', str(source)+'/', str(destination)+'/'], timeout=None, env=os.environ | {'LC_ALL': 'C'},
    )
    if status == 24 and vanished is not None:
        vanished.append((Path(source), Path(destination), output))
        return

    if status:
        message = f'Could not copy persistent files from {source} to {destination} (rsync exit {status})'
        if output.strip():
            message += ':\n' + output.strip()
        raise RouterError(message)


def persistent_files(destination, *, source, **options):
    if source is not None:
        copy_directory(source, destination, exclude=(*CONFIG_EXCLUDES, *options.get('exclude', ())),
                       vanished=options.get('vanished'))


def daemon_state(destination, *, source, live_state=None, **options):
    if live_state is not None:
        copy_directory(Path(live_state), destination/'.nvyr', exclude=IMAGE_LOCAL, vanished=options.get('vanished'))


def stage_workload_store(staging, source, location):
    """Copy a native Podman store into the incoming image's independent writable root."""
    if source.is_dir():
        print(f'Copying local workload {location.name}...', flush=True)
        destination = staging / 'overlay/upper' / location.relative_to('/')
        # Container image and secret operations take this lock exclusively.
        with (CONTAINER_RUNTIME / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            copy_directory(source, destination)


def account_stores(images):
    """Yield only image and secret directories, with each source held open during use."""
    if images is None:
        return
    root = images
    for _ in WORKLOAD_IMAGES.relative_to('/').parts:
        root = root.parent
    stores = root / container_accounts.STORES.relative_to('/')
    if not stores.is_dir():
        return
    for directory in sorted(stores.iterdir()):
        if not directory.name.isdecimal():
            continue
        for relative in ('images', 'graph/secrets'):
            try:
                descriptor = filesystem.open_directory(directory, relative)
            except FileNotFoundError:
                continue
            try:
                yield Path(f'/proc/{os.getpid()}/fd/{descriptor}'), container_accounts.STORES / directory.name / relative
            finally:
                os.close(descriptor)


# Migration steps own separate parts of the target. Future persistent services
# can add a provider here without changing image publication or boot selection.
PROVIDERS = (persistent_files, daemon_state)


def affected_containers(issues, destination, *, state=None):
    """Attribute vanished paths to configured bind volumes without querying Podman."""
    saved = destination / SAVED
    configuration = None
    if state is not None and state.is_file():
        configuration = json.loads(state.read_text()).get('configuration')
    if configuration is None and saved.is_file():
        configuration, _ = read_saved(saved)
    if configuration is None:
        return []

    paths = []
    for source, target, output in issues:
        for name in re.findall(r'^file has vanished: "(.*)"$', output, flags=re.MULTILINE):
            path = Path(name)
            if path.is_relative_to(source):
                paths.append(Path('/config') / target.relative_to(destination) / path.relative_to(source))

    affected = set()
    for name, container in configuration.get('container', {}).get('name', {}).items():
        for volume, settings in container.get('volume', {}).items():
            location = settings.get('source')
            if not location:
                continue
            location = Path(location)
            if not location.is_absolute():
                location = Path(VOLUME_ROOT) / location
            if any(path == location or path.is_relative_to(location) for path in paths):
                affected.add((name, volume, str(location)))
    return sorted(affected)


def prepare(staging, *, source=None, retain=True, ssh_keys=True, administrator=None,
            live_state=None, lock_state=None, exclude=(), developer=None, confirm_vanished=None,
            workload_images=None, workload_secrets=None, plan=None, versions=None):
    """Copy durable data and install the reviewed configuration into private staging."""
    destination = staging/'config'

    guard = configuration_snapshot(lock_state) if lock_state else nullcontext()
    vanished = [] if confirm_vanished is not None else None

    with guard:
        state = live_state or lock_state or (source / '.nvyr' if source is not None else None)
        if retain:
            if plan is None or source is None:
                raise RouterError('Missing reviewed configuration for retention')
            plan.check_source(source, state)
        elif source is not None:
            image_upgrade.check_source_paths(source)

        for provider in PROVIDERS:
            provider(destination, source=source, live_state=live_state, exclude=exclude, vanished=vanished)

        if vanished:
            affected = affected_containers(vanished, destination, state=state / 'state.json' if state else None)

    # Never hold configd's snapshot lock while waiting for a human decision.
    if vanished and not confirm_vanished(vanished, affected):
        raise RouterError('Installation cancelled because persistent files vanished during copying')

    private = destination/'.nvyr'
    policy = private/'login/developer.json'
    # Image additions preserve installation policy, even when choosing factory configuration.
    # Only a fresh install supplies developer explicitly; upgrades never ask this question.
    developer_policy = (json.loads(policy.read_text()) if policy.exists() else {'enabled': False})
    if developer is not None:
        developer_policy = {'enabled': developer}

    # Reserved paths cannot be links supplied by a user through writable /config.
    for path in (private, destination/SAVED, destination/'nvyr-images'):
        if path.is_symlink():
            raise RouterError(f'Reserved configuration path cannot be a symlink: {path.name}')

    saved = destination/SAVED
    if retain and source is not None and not saved.is_file():
        raise RouterError('The source image has no saved configuration; save it first or choose factory defaults')

    if retain:
        configuration, metadata = unpack_saved(plan.saved)
    else:
        configuration = factory_configuration(developer=developer_policy['enabled'])
        metadata = {'factory': True}
        if versions is not None:
            metadata['section_versions'] = versions

        # A factory choice must not resurrect committed accounts or a rollback
        # journal on the next boot. User-owned files outside .nvyr remain copied.
        keys = private/'ssh'
        if ssh_keys and keys.is_dir():
            shutil.move(keys, staging/'ssh-transfer')

        if private.exists():
            shutil.rmtree(private)

        if (staging/'ssh-transfer').exists():
            private.mkdir(mode=0o700)
            shutil.move(staging/'ssh-transfer', private/'ssh')

    if administrator:
        metadata = dict(metadata, factory=False)
        username, encrypted = administrator
        configuration = deepcopy(configuration)

        # The installer-selected account replaces factory credentials on a fresh
        # install. Other users from an explicitly selected saved config survive.
        if not retain:
            configuration['system']['login']['user'] = {}

        configuration.setdefault('system', {}).setdefault('login', {}).setdefault('user', {})[username] = {
            'role': 'dev-admin' if developer_policy['enabled'] else 'sys-admin',
            'authentication': {'encrypted-password': encrypted}}

        if 'dependencies' in metadata:
            # Fresh installs run on the live target and replace the initial administrator.
            from nvyr.helpers.dependencies import Dependencies
            from nvyr.schema import Schema

            metadata['dependencies'] = Dependencies(Schema.bundled()).document(configuration)

    if not ssh_keys and (private/'ssh').exists():
        shutil.rmtree(private/'ssh')

    private.mkdir(mode=0o700, exist_ok=True)
    os.chown(private, 0, 0)
    private.chmod(0o700)
    atomic_json(policy, developer_policy)

    group_text = cmd(['unsquashfs', '-cat', str(staging/'filesystem.squashfs'), 'etc/group'], timeout=None)
    group = next((int(line.split(':')[2]) for line in group_text.splitlines()
                  if line.startswith('nvyr-access:')), None)
    if group is None:
        raise RouterError('Incoming image lacks the nVyR access group')

    os.chown(destination, 0, group)
    destination.chmod(0o1775)  # Users can create files, but cannot replace root-owned entries.

    archive = destination/'nvyr-images'
    archive.mkdir(exist_ok=True)
    os.chown(archive, 0, group)
    archive.chmod(0o2775)

    atomic_json(saved, saved_document(configuration, metadata=metadata), mode=0o644)

    if workload_images is not None:
        stage_workload_store(staging, workload_images, WORKLOAD_IMAGES)
    if retain and workload_secrets is not None:
        stage_workload_store(staging, workload_secrets, WORKLOAD_SECRETS)
    if retain:
        for account_store, location in account_stores(workload_images):
            stage_workload_store(staging, account_store, location)
