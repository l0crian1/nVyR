"""BFD session operands and ownership within the integrated FRR configuration."""

from ipaddress import ip_address

from nvyr.errors import ValidationError
from nvyr.tree import lookup


def verify_profile(settings, context, path, key='profile'):
    name = settings.get(key)
    # FRR accepts unresolved profile names and silently uses its native timers.
    if name and name not in lookup(context.effective, ('protocols', 'bfd', 'profile'), {}):
        raise ValidationError(f'{path}: BFD profile {name!r} is not configured')


def peer_header(peer, vrf):
    words = ['peer', str(ip_address(peer['remote-address']))]
    if 'multihop' in peer:
        words.append('multihop')
    if 'local-address' in peer:
        words.extend(('local-address', str(ip_address(peer['local-address']))))
    if vrf != 'default':
        words.extend(('vrf', vrf))
    if 'interface' in peer:
        words.extend(('interface', peer['interface']))
    return ' '.join(words)


def settings_commands(settings):
    for key, default in [('detect-multiplier', 3), ('transmit-interval', 300),
                         ('receive-interval', 300), ('minimum-ttl', 254)]:
        if key in settings and int(settings[key]) != default:
            yield f'{key} {int(settings[key])}'
    for key, native in [('passive', 'passive-mode'), ('disable', 'shutdown'),
                        ('log-session-changes', 'log-session-changes')]:
        if key in settings:
            yield native
    if 'echo' in settings:
        yield 'echo-mode'
        for key, value in settings['echo'].items():
            interval = 'disabled' if value == 'disabled' else int(value)
            if interval != 50:
                yield f'echo {key} {interval}'
    if 'profile' in settings:
        yield 'profile ' + settings['profile']
    auth = settings.get('authentication', {})
    if 'key-chain' in auth:
        yield 'authentication key-chain ' + auth['key-chain']
    if 'meticulous' in auth:
        yield 'authentication algorithm meticulous'


def scoped_lines(text):
    """Identify profile/peer submodes without taking ownership of other BFD commands."""
    inside = False
    scope = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            inside = line == 'bfd'
            scope = None
        if inside and line.startswith((' profile ', ' peer ')):
            scope = line.strip()
        yield line, scope
        if line == ' exit':
            scope = None


class Bfd:
    def desired(self, text):
        scopes = sorted({scope for _, scope in scoped_lines(text) if scope})
        return self.select(text, scopes)

    def select(self, text, scopes):
        sections = {}
        owned = set(scopes)
        for line, scope in scoped_lines(text):
            if scope in owned:
                commands = sections.setdefault(scope, [])
                if line.startswith('  '):
                    commands.append(line.strip())
        result = {scope: [] for scope in owned}
        for scope, commands in sections.items():
            lines = [' ' + scope]
            lines.extend('  ' + command for command in sorted(commands))
            lines.append(' exit')
            result[scope] = ['\n'.join(lines)]
        return result

    def replace(self, text, desired):
        lines = []
        inserted = False
        for line, scope in scoped_lines(text):
            if scope in desired or line == 'end':
                continue
            lines.append(line)
            if line == 'bfd':
                inserted = True
                lines.extend(self.blocks(desired))
        if not inserted and any(desired.values()):
            lines.extend(['bfd', *self.blocks(desired), 'exit'])
        return '\n'.join([*lines, 'end', ''])

    @staticmethod
    def blocks(desired):
        for scope in sorted(desired, key=lambda name: (not name.startswith('profile '), name)):
            yield from desired[scope]


adapter = Bfd()
