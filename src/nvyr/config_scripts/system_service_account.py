"""Reconcile non-login Linux service identities and their reserved numeric IDs."""

import grp
from pathlib import Path
import pwd

from nvyr.errors import RecoveryError, RouterError, ValidationError
from nvyr.helpers import accounts, container_accounts, containers
from nvyr.helpers.process import cmd
from nvyr.storage import atomic_json
from nvyr.tree import lookup


ROOT = ('system', 'service-account')
SHELL = '/usr/sbin/nologin'


def generate_missing(explicit, owner, state_directory):
    services = lookup(explicit, ROOT, {})
    if not any('uid' not in settings for settings in services.values()):
        return

    records = accounts.service_reservations(state_directory)
    _, logins = accounts.manager.ledger(state_directory)
    used = {record['uid'] for record in (*records.values(), *logins.values())}
    used.update(int(settings['uid']) for settings in services.values() if 'uid' in settings)
    used.update(user.pw_uid for user in pwd.getpwall())
    used.update(group.gr_gid for group in grp.getgrall())
    available = (uid for uid in range(60000, 65000) if uid not in used)
    for name in sorted(services):
        if 'uid' in services[name]:
            continue
        uid = records[name]['uid'] if name in records else next(available, None)
        if uid is None:
            raise ValidationError('No automatic service-account IDs remain available')
        yield (*ROOT, name, 'uid'), str(uid)


def get_config(context):
    return lookup(context.effective, ROOT, {})


def verify(services, context):
    records = accounts.service_reservations(context.state_directory)
    if not services and not any(record['active'] for record in records.values()):
        return
    _, logins = accounts.manager.ledger(context.state_directory)
    login_names = lookup(context.effective, ('system', 'login', 'user'), {})
    reserved = {record['uid']: name for name, record in records.items()}
    login_ids = {record['uid'] for record in logins.values()}
    users = pwd.getpwall()
    groups = grp.getgrall()

    for name in services.keys() | {name for name, record in records.items() if record['active']}:
        record = records.get(name, {})
        uid = int(services[name]['uid']) if name in services else record['uid']
        active = record.get('active', False)
        # Names and reserved IDs are identities on both fresh installs and retained upgrades.
        if name in logins or name in login_names or uid in login_ids:
            raise ValidationError(f'Service account {name} conflicts with a login account')
        # Reassigning or renumbering an identity changes access to files it already owns.
        if record.get('uid', uid) != uid or reserved.setdefault(uid, name) != name:
            raise ValidationError(f'Service account {name}: UID {uid} conflicts with a reserved service identity')
        # Existing Linux records must belong to this managed account and its private group.
        for user in users:
            if user.pw_name == name or user.pw_uid == uid:
                if not active or (user.pw_name, user.pw_uid, user.pw_gid) != (name, uid, uid):
                    raise ValidationError(f'Service account {name}: Linux user name or UID {uid} is already in use')
        for group in groups:
            if group.gr_name == name or group.gr_gid == uid:
                if not active or (group.gr_name, group.gr_gid) != (name, uid):
                    raise ValidationError(f'Service account {name}: Linux group name or GID {uid} is already in use')


def generate(services, context):
    return services


def reconcile(services, directory):
    records = accounts.service_reservations(directory)
    path = Path(directory) / 'login/service-accounts.json'
    for name, settings in services.items():
        uid = int(settings['uid'])
        if not records.get(name, {}).get('active'):
            records[name] = {'uid': uid, 'active': True}
            atomic_json(path, records)

        try:
            group = grp.getgrnam(name)
        except KeyError:
            cmd(['groupadd', '--gid', str(uid), name])
        else:
            if group.gr_gid != uid:
                raise RouterError(f'GID changed for service account {name}')

        home = Path('/home') / name
        user = accounts.manager.account(name)
        if user is None:
            if home.is_symlink() or (home.exists() and (not home.is_dir() or home.stat().st_uid != uid)):
                raise RouterError(f'Service account {name}: home is already occupied')
            cmd(['useradd', '--uid', str(uid), '--gid', name, '--no-user-group', '--shell', SHELL,
                 '--create-home', '--home-dir', str(home), '-K', 'HOME_MODE=0700', '-K', 'SUB_UID_COUNT=0',
                 '-K', 'SUB_GID_COUNT=0', '--password', '!', name])
        elif (user.pw_uid, user.pw_gid, user.pw_shell, user.pw_dir) != (uid, uid, SHELL, str(home)):
            raise RouterError(f'Linux identity of service account {name} changed outside nVyR')

    for name, record in records.items():
        if name in services or not record['active']:
            continue
        user = accounts.manager.account(name)
        if user is not None:
            if user.pw_uid != record['uid']:
                raise RouterError(f'UID changed for service account {name}')
            if (container_accounts.STORES / str(user.pw_uid) / 'storage.conf').is_file():
                cmd(containers.worker_command('retire-account', name), timeout=180)
            cmd(['userdel', name])
        groups = {group.gr_name: group.gr_gid for group in grp.getgrall()}
        if name in groups:
            if groups[name] != record['uid']:
                raise RouterError(f'GID changed for service account {name}')
            cmd(['groupdel', name])
        record['active'] = False
        atomic_json(path, records)


def apply(services, context):
    try:
        reconcile(services, context.state_directory)
    except (OSError, RouterError) as error:
        if context.recovery:
            raise
        try:
            reconcile(lookup(context.previous, ROOT, {}), context.state_directory)
        except (OSError, RouterError) as rollback:
            raise RecoveryError(f'Service account apply failed: {error}. Could not restore accounts: {rollback}') from rollback
        raise

