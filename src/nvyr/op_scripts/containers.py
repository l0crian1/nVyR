#!/usr/bin/env python3
"""Read Podman directly; delegate workload changes to the host apply worker."""

from getpass import getpass, GetPassWarning
import json
import os
import subprocess
import sys
import time
import warnings

from nvyr import opmode
from nvyr.errors import RecoveryError, RouterError
from nvyr.config_scripts import container as container_script
from nvyr.helpers import container_accounts, container_config as config
from nvyr.helpers.validators import container_image as image_reference
from nvyr.helpers.container_operations import configured_state, display, read_output
from nvyr.helpers.containers import worker_command
from nvyr.helpers.process import call
from nvyr.helpers.container_accounts import cmd, rc_cmd


def _pull(reference, *, name=None, report=print):
    if not image_reference(reference):
        raise RouterError('Use a container image name with an optional registry, tag or digest')

    current = configured_state()
    container_script.configure_registry(container_script.registry_text(current['configuration']))
    status, output = rc_cmd(['podman', 'image', 'exists', '--', reference])
    if status not in (0, 1):
        raise RouterError(output.strip() or 'Could not read the local image store')

    previous = ''
    if status == 0:
        previous = cmd(['podman', 'image', 'inspect', '--format', '{{.Id}}', '--', reference]).strip()
    cmd(['podman', 'pull', '--quiet', '--', reference], timeout=1800)
    image = cmd(['podman', 'image', 'inspect', '--format', '{{.Id}}', '--', reference]).strip()
    if previous == image:
        report(f'Already up to date: {reference} ({image[:12]})')
    elif previous:
        report(f'Updated {reference}: {previous[:12]} -> {image[:12]}')
    else:
        report(f'Downloaded {reference} ({image[:12]})')

    if name:
        report(f'Use "restart container {name}" to start it with the local image.')
    else:
        report('Running containers keep their current image until restarted.')


def matching_tags(reference, tags):
    """Find the local tags supplying a configured repository name or digest."""
    repository = reference.split('@', 1)[0]
    tag = 'latest'
    if ':' in repository.rsplit('/', 1)[-1]:
        repository, tag = repository.rsplit(':', 1)
    if repository.startswith('docker.io/') and repository.count('/') == 1:
        repository = repository.replace('docker.io/', 'docker.io/library/', 1)
    first = repository.split('/', 1)[0]
    qualified = '/' in repository and ('.' in first or ':' in first or first == 'localhost')

    matches = set()
    for candidate in tags:
        name, suffix = candidate.rsplit(':', 1)
        if tag != suffix and '@' not in reference:
            continue
        if name == repository or (not qualified and name.endswith('/' + repository)):
            matches.add(candidate)
    return matches


def _remove(reference):
    if not image_reference(reference):
        raise RouterError('Use a local image name or image ID')

    references = {}
    owner = container_accounts.current.get()
    configuration = config.by_owner(configured_state()['configuration'], owner.name if owner else None)
    for name, section in configuration.get('name', {}).items():
        references.setdefault(section['image'], []).append(name)

    if references:
        image = json.loads(read_output(['podman', 'image', 'inspect', '--', reference]))[0]
        identifier = image['Id'].removeprefix('sha256:')
        tags = set(image.get('RepoTags') or ())
        removed = matching_tags(reference, tags)
        removes_image = ('@' in reference or identifier.startswith(reference.removeprefix('sha256:'))
                         or not removed or removed == tags)
        dependents = []
        for configured, names in references.items():
            if not removes_image:
                matches = matching_tags(configured, tags)
                if identifier.startswith(configured.removeprefix('sha256:')):
                    continue
                if matches and (matches.isdisjoint(removed) or ('@' in configured and matches - removed)):
                    continue

            # Podman resolves registry aliases and short names against the local store.
            status, output = rc_cmd(['podman', 'image', 'exists', '--', configured])
            if status == 1:
                continue
            if status:
                raise RouterError(output.strip() or 'Could not read the local image store')
            current = read_output(['podman', 'image', 'inspect', '--format', '{{.Id}}', '--', configured]).strip()
            if current.removeprefix('sha256:') == identifier:
                dependents.extend(names)
        if dependents:
            raise RouterError(f'Image {reference} is configured for: {", ".join(sorted(dependents))}')

    print(cmd(['podman', 'rmi', '--', reference]).strip())


def _restart(name, *, report=print):
    """Restart an enabled managed container and the workloads sharing its namespace."""
    if container_script.state_path().with_suffix('.pending.json').exists():
        raise RecoveryError('An interrupted container operation needs recovery before restarting containers.')

    configuration = configured_state()['configuration']
    section = configuration.get('name', {}).get(name)
    if section is None:
        raise RouterError(f'Container {name} is not configured')
    if not config.enabled(section, configuration):
        raise RouterError(f'Container {name} or its network provider is configured disabled')

    units = []
    for member in config.with_dependents([name], configuration):
        if not config.enabled(configuration['name'][member], configuration):
            continue
        # Never restart a foreign container that has reused a configured name.
        container_script.owned('container', member)
        unit = config.unit_name(member)
        if not (container_script.unit_directory() / (unit + '.container')).is_file():
            raise RouterError(f'Container {member} has no generated service; reapply its configuration first')
        units.append(unit + '.service')

    cmd(['systemctl', 'reset-failed', *units])
    # One systemd transaction orders stops and starts, and waits for every requested child.
    cmd(['systemctl', 'restart', *units], timeout=None)
    report(f'Container {name} service restarted.')


def _restart_pod(name, *, report=print):
    """Restart the pod and its enabled members through Quadlet's dependencies."""
    if container_script.state_path().with_suffix('.pending.json').exists():
        raise RecoveryError('An interrupted container operation needs recovery before restarting pods.')
    configuration = configured_state()['configuration']
    section = configuration.get('pod', {}).get(name)
    if section is None:
        raise RouterError(f'Pod {name} is not configured')
    if 'disable' in section:
        raise RouterError(f'Pod {name} is configured disabled')
    if container_script.owned('pod', name):
        container_script.validate_pod_members(name, configuration.get('name', {}))
    unit = config.pod_unit_name(name)
    if not (container_script.unit_directory() / (unit + '.pod')).is_file():
        raise RouterError(f'Pod {name} has no generated service; reapply its configuration first')
    members = [config.unit_name(member) + '.service'
               for member, settings in configuration.get('name', {}).items()
               if settings.get('pod') == name and config.enabled(settings, configuration)]
    cmd(['systemctl', 'reset-failed', unit + '.service', *members])
    cmd(['systemctl', 'restart', unit + '.service'], timeout=None)
    # A pod's start job completes before its WantedBy members finish starting.
    if members:
        cmd(['systemctl', 'start', *members], timeout=None)
    report(f'Pod {name} and its enabled containers restarted.')


def _worker(operation, *arguments, account=None):
    status = call(worker_command(operation, *arguments, **({'account': account} if account else {})), new_process_group=False)
    if status:
        raise SystemExit(status)


@opmode.command
def show(name: str | None = None, detail: bool = False, raw: bool = False):
    return display('containers', name=name, detail=detail, raw=raw)


@opmode.command
def pods(name: str | None = None, raw: bool = False):
    return display('pods', name=name, raw=raw)


@opmode.command
def routes(name: str, pod: bool = False, raw: bool = False):
    options = json.dumps({'name': name, 'pod': pod, 'raw': raw})
    return read_output(worker_command('routes', options))


@opmode.command
def restart_pod(name: str):
    _worker('restart-pod', name)


@opmode.command
def networks(name: str | None = None, raw: bool = False):
    return display('networks', name=name, raw=raw)


@opmode.command
def images(raw: bool = False, service_account: str | None = None):
    if service_account:
        return read_output(worker_command('view', json.dumps({'view': 'images', 'raw': raw}), account=service_account))
    return display('images', raw=raw)


@opmode.command
def statistics(name: str | None = None, follow: bool = False, raw: bool = False):
    if not follow:
        return display('statistics', name=name, raw=raw)

    try:
        while True:
            output = display('statistics', name=name, raw=raw)
            if sys.stdout.isatty() and not raw:
                print('\033[H\033[2J', end='')
            print(output, end='' if output.endswith('\n') else '\n', flush=True)
            time.sleep(2)
    except (KeyboardInterrupt, EOFError):
        return None


@opmode.command
def restart(name: str):
    _worker('restart', name)


@opmode.command
def connect(name: str, send_command: str | None = None):
    """Enter a container shell or execute a command without host shell evaluation."""
    options = json.dumps({'name': name, 'command': send_command})
    status = call(worker_command('connect', options, terminal=send_command is None), new_process_group=False)
    if status:
        raise SystemExit(status)


@opmode.command
def secrets(service_account: str | None = None):
    return read_output(worker_command('secrets', account=service_account))


def _write_secret(operation, name, from_file, account=None):
    if from_file is not None:
        user = os.environ.get('NVYR_CALLER_USER')
        if not user or not os.path.isabs(from_file):
            raise RouterError('from-file requires an authenticated operator and an absolute file path')
        _worker(operation, name, user, from_file, account=account)
        return

    if not sys.stdin.isatty():
        raise RouterError('Enter the value at an interactive terminal or use from-file')
    with warnings.catch_warnings():
        warnings.simplefilter('error', GetPassWarning)
        try:
            value = getpass('Secret value (hidden): ')
        except GetPassWarning:
            raise RouterError('This terminal cannot hide secret input') from None
    status = subprocess.run(worker_command(operation, name, account=account), input=value.encode()).returncode
    if status:
        raise SystemExit(status)


@opmode.command
def add_secret(name: str, from_file: str | None = None, service_account: str | None = None):
    _write_secret('add-secret', name, from_file, account=service_account)


@opmode.command
def update_secret(name: str, from_file: str | None = None, service_account: str | None = None):
    _write_secret('update-secret', name, from_file, account=service_account)


@opmode.command
def delete_secret(name: str, service_account: str | None = None):
    _worker('delete-secret', name, account=service_account)


@opmode.command
def add(image: str, service_account: str | None = None):
    _worker('add', image, account=service_account)


@opmode.command
def remove(image: str, service_account: str | None = None):
    _worker('remove', image, account=service_account)


@opmode.command
def update(image: str, service_account: str | None = None):
    _worker('update', image, account=service_account)


@opmode.command
def update_container(name: str):
    _worker('update-container', name)


if __name__ == '__main__':
    opmode.run()
