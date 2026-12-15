"""Keepalived configuration formatting, service control and live election state."""

from hashlib import blake2s
from ipaddress import ip_interface
import json
from pathlib import Path
import time

from nvyr.errors import RouterError
from nvyr.helpers.process import cmd, run

ROOT = Path('/run/nvyr-keepalived')
UNIT = 'nvyr-keepalived.service'


def vmac_name(group):
    """Keep one Linux interface name per election, even when two links reuse a VRID."""
    suffix = group if len(group) <= 10 else blake2s(group.encode(), digest_size=5).hexdigest()
    return 'vrrp-' + suffix


def tracking(settings):
    return settings.get('track', {}).get('interface', {})


def active_members(configuration, sync):
    groups = configuration.get('group', {})
    return [name for name in sync.get('member', []) if name in groups and 'disable' not in groups[name]]


def instance_tracking(configuration, name):
    result = dict(tracking(configuration['group'][name]))
    # With one enabled member, apply the shared tracking directly to that instance.
    for sync in configuration.get('sync-group', {}).values():
        if active_members(configuration, sync) == [name]:
            result.update(tracking(sync))
    return result


def addresses(settings):
    return sorted(map(ip_interface, settings['address']), key=lambda addr: (not addr.ip.is_link_local, int(addr.ip)))


def install(plan):
    from nvyr.helpers.template import write

    configuration = ROOT / 'keepalived.conf'
    if plan is None:
        if configuration.exists():
            cmd(['systemctl', 'stop', UNIT])
            configuration.unlink()
        return

    ROOT.mkdir(mode=0o700, exist_ok=True)
    active = run(['systemctl', 'is-active', '--quiet', UNIT]) == 0
    if active and configuration.exists() and configuration.read_text() == plan:
        return

    candidate = ROOT / 'candidate.conf'
    write(candidate, plan)
    try:
        cmd(['keepalived', '--config-test', '--use-file', str(candidate)], timeout=30)
        candidate.replace(configuration)
    finally:
        candidate.unlink(missing_ok=True)

    if active:
        marker = ROOT / 'reload'
        marker.touch()
        cmd(['systemctl', 'reload', UNIT])
        deadline = time.monotonic() + 10
        while marker.exists():
            if time.monotonic() >= deadline:
                raise RouterError('Keepalived did not finish reading its configuration')
            time.sleep(0.05)
    else:
        cmd(['systemctl', 'start', UNIT])


def read_dump(signal, filename, parse):
    import fcntl

    path = ROOT / filename
    with (ROOT / 'show.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path.unlink(missing_ok=True)
        cmd(['systemctl', 'kill', '--kill-whom=main', '--signal=' + signal, UNIT])
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                result = parse(path.read_text())
                if result is not None:
                    return result
            except (FileNotFoundError, json.JSONDecodeError):
                pass
            time.sleep(0.025)
    raise RouterError('Keepalived did not return VRRP state')


def snapshot():
    if not ROOT.is_dir() or run(['systemctl', 'is-active', '--quiet', UNIT]) != 0:
        return {}

    def records(document):
        return {row['data']['iname']: row['data'] for row in json.loads(document)['vrrp']}

    return read_dump(cmd(['keepalived', '--signum=JSON']).strip(), 'keepalived.json', records)


def active_router(group):
    # The native text dump includes the advertiser's IP. The JSON API only exports its priority.
    def router(document):
        selected = False
        master = None
        state = None
        for line in document.splitlines():
            field, _, value = line.strip().partition(' = ')
            if field == 'VRRP Instance':
                selected = value == group
            elif selected and field == 'State':
                state = value
            elif selected and field == 'Master router':
                master = value
            elif selected and field == 'Using src_ip':
                return (value.split()[0] if state == 'MASTER' else master) or '—'
        return None

    return read_dump('USR1', 'keepalived.data', router)
