"""Own RIP process blocks and RIP leaves inside shared FRR interface blocks."""

import re

from nvyr.helpers.frr_interface_protocol import InterfaceProtocol


def normalize(commands, protocol, interface):
    """Normalize only defaults omitted by FRR's native configuration writer."""
    commands = set(commands)
    if interface:
        prefix = 'ipv6 ripng' if protocol == 'ripng' else 'ip rip'
        commands.discard(prefix + ' split-horizon')
        commands = {line.removesuffix(' auth-length old-ripd') for line in commands}
    else:
        commands.difference_update({'default-metric 1', 'timers basic 30 180 120'})
        if 'passive-interface default' in commands:
            commands = {line for line in commands if not line.startswith('passive-interface ')
                        or line == 'passive-interface default'}
        else:
            commands = {line for line in commands if not line.startswith('no passive-interface ')}
    return commands


class Rip(InterfaceProtocol):
    def __init__(self, protocol):
        self.protocol = protocol
        self.interface_prefix = 'ipv6 ripng ' if protocol == 'ripng' else 'ip rip '
        self.process = re.compile(r'^router ' + self.protocol + r'(?: vrf \S+)?$')

    def normalize(self, commands, interface):
        return sorted(normalize(commands, self.protocol, interface))


adapters = {protocol: Rip(protocol) for protocol in ('rip', 'ripng')}
