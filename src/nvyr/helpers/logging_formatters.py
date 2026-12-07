"""File routing and rotation configuration for nVyR's local log collectors."""

import json

from nvyr.tree import lookup


LEVELS = ('emerg', 'alert', 'crit', 'err', 'warn', 'notice', 'info', 'debug')
SERVICES = {
    'firewall-lists': ('nvyr-firewall-lists',),
    'configd': ('nvyr-configd',),
    'netlinkd': ('nvyr-netlinkd', 'nvyr-interface-naming', 'nvyr-dhcp4'),
    'bgp': ('bgpd',),
    'static': ('staticd',),
    'zebra': ('zebra',),
    'ospf': ('ospfd', 'ospf6d'),
    'rip': ('ripd',),
    'ripng': ('ripngd',),
    'isis': ('isisd',),
    'openfabric': ('fabricd',),
    'ntp': ('chronyd', 'nvyr-ntp'),
    'lldp': ('lldpd', 'lldpcli'),
    'ssh': ('sshd', 'sshd-session'),
    'dhcp-server': ('kea-dhcp4',),
    'dhcpv6-server': ('kea-dhcp6',),
}
ROOT = '/var/log/nvyr'


def conntrack_filters(options):
    """Format protocol selection for ulogd's native NFCT subscription."""
    selected = lookup(options, ('filter',), {})
    result = {}
    protocols = lookup(selected, ('protocol',), [])
    if protocols:
        result['accept_proto_filter'] = ','.join(sorted(set(protocols)))
    return result


def conntrack(configuration, *, namespace=None):
    """Prepare a selected event stream without changing connection accounting."""
    from nvyr.helpers import template

    options = lookup(configuration, ('firewall', 'global-options', 'connection-tracking', 'logging'), None)
    if options is None:
        return None
    bits = {'new': 1, 'destroy': 4}
    mask = sum(bits[event] for event in set(lookup(options, ('event',), [])))
    from nvyr.helpers import service_vrf
    filename = f'firewall/svrf-{service_vrf.identifier(namespace)}-conntrack.log' if namespace else 'conntrack.log'
    contents = template.render('logging/conntrack.conf.j2', {'configuration': options, 'event_mask': mask, 'filename': filename})
    return {'contents': contents, 'mask': mask}


def level(configuration, service):
    options = lookup(configuration, ('system', 'logging'), {})
    return lookup(options, ('service', service, 'level'), options.get('level', 'info'))


def severity(options, service):
    """Translate a schema-validated threshold to rsyslog's numeric severity."""
    value = lookup(options, ('service', service, 'level'), options.get('level', 'info'))
    return LEVELS.index(value)


def program_condition(identifiers):
    return ' or '.join('$programname == ' + json.dumps(name) for name in identifiers)


def render(options):
    """Use the same native templates for configured and early-boot collectors."""
    from nvyr.helpers import template

    variables = {'configuration': options}
    return {
        'rsyslog': template.render('logging/rsyslog.conf.j2', variables),
        'logrotate': template.render('logging/logrotate.conf.j2', variables),
    }


def ulogd(identifier, path):
    """One NFLOG subscription per service, avoiding reloads of unrelated groups."""
    return '\n'.join([
        '[global]', 'logfile="syslog"', 'loglevel=5',
        'stack=packets:NFLOG,base:BASE,interfaces:IFINDEX,addresses:IP2STR,print:PRINTPKT,file:LOGEMU',
        '', '[packets]', f'group={identifier}', '', '[file]',
        f'file="{path}"', 'sync=1', '',
    ])
