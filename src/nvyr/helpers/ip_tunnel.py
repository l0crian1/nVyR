"""Fixed-peer tunnel settings shared by netlinkd and operational inspection."""

from ipaddress import IPv4Address, ip_address
from socket import htons

from nvyr.errors import ValidationError
from nvyr.helpers.bridge_netlink import query, write

GRE_KINDS = ('gre', 'gretap', 'ip6gre', 'ip6gretap')
MODES = {'ipip': ('ipip', 'mplsip', 'any'), 'sit': ('ip6ip',), 'ip6tnl': ('any', 'ipip6', 'ip6ip6')}
KINDS = (*GRE_KINDS, *MODES)
MODE_PROTOCOL = {'any': 0, 'ipip': 4, 'ipip6': 4, 'ip6ip': 41, 'ip6ip6': 41, 'mplsip': 137}


def number(value):
    text = str(value)
    return int(text, 16 if text.lower().startswith('0x') else 10)


def key_address(value):
    if value is None:
        return None
    return str(IPv4Address(value if '.' in str(value) else int(value)))


def settings(profile):
    kind, options = next(iter(profile['encapsulation'].items()))
    ipv6 = kind.startswith('ip6')
    outer = profile.get('outer', {}).get('ipv6' if ipv6 else 'ipv4', {})
    local = profile.get('source-address')
    result = {'local': str(ip_address(local)) if local else 'any', 'remote': str(ip_address(profile['remote-address'])),
              'dev': profile.get('source-vrf') or profile.get('source-interface'),
              'fwmark': number(profile.get('firewall-mark', 0))}
    if kind in MODES:
        result['mode'] = 'ip6ip' if kind == 'sit' else options['mode']
    else:
        for prefix, direction in [('i', 'input'), ('o', 'output')]:
            flags = options.get(direction, {})
            result[prefix + 'key'] = key_address(flags.get('key', options.get('key')))
            result[prefix + 'seq'] = 'sequence' in flags
            result[prefix + 'csum'] = 'checksum' in flags

    ttl = outer.get('hop-limit', 64) if ipv6 else outer.get('ttl', 0)
    result['ttl'] = 0 if ttl == 'inherit' else int(ttl)
    if ipv6:
        for field, option in [('traffic-class', 'tclass'), ('flow-label', 'flowlabel')]:
            value = outer.get(field, 0)
            result[option] = 'inherit' if value == 'inherit' else int(value)
        limit = outer.get('encapsulation-limit', 4)
        result['encaplimit'] = 'none' if limit == 'none' else int(limit)
        result['allow-localremote'] = 'allow-local-remote' in outer
    else:
        tos = outer.get('tos', 0)
        result.update(tos=1 if tos == 'inherit' else int(tos), pmtudisc='disable-path-mtu-discovery' not in outer)
        if kind in GRE_KINDS:
            result['ignore-df'] = 'ignore-df' in outer
    return result


def observed(kind, data):
    result = {'local': data['local'], 'remote': data['remote'], 'dev': data.get('link'),
              'fwmark': number(data.get('fwmark', 0)), 'ttl': data['ttl']}
    if kind in MODES:
        result['mode'] = data['proto']
    else:
        for direction in ('i', 'o'):
            result[direction + 'key'] = data.get(direction + 'key')
            for flag in ('seq', 'csum'):
                result[direction + flag] = bool(data.get(direction + flag))

    if kind.startswith('ip6'):
        for option in ('tclass', 'flowlabel'):
            inherit = data.get('ip6_tnl_f_use_orig_' + option)
            result[option] = 'inherit' if inherit else number(data.get(option, 0))
        result['encaplimit'] = 'none' if data.get('ip6_tnl_f_ign_encap_limit') else data['encap_limit']
        result['allow-localremote'] = bool(data.get('ip6_tnl_f_allow_local_remote'))
    else:
        result.update(tos=number(data.get('tos', 0)), pmtudisc=data['pmtudisc'])
        if kind in GRE_KINDS:
            result['ignore-df'] = bool(data.get('ignore_df'))
    return result


def arguments(kind, values):
    args = ['type', kind, 'local', values['local'], 'remote', values['remote'],
            'fwmark', str(values['fwmark']), 'ttl', str(values['ttl'])]
    if values['dev']:
        args.extend(['dev', values['dev']])
    if kind in MODES:
        args.extend(['mode', values['mode']])
    else:
        for prefix in ('i', 'o'):
            key = prefix + 'key'
            args.extend([key, values[key]] if values[key] is not None else ['no' + key])
            for option in (prefix + 'seq', prefix + 'csum'):
                args.append(option if values[option] else 'no' + option)

    if kind.startswith('ip6'):
        for option in ('tclass', 'flowlabel'):
            value = values[option]
            args.extend([option, value if value == 'inherit' else hex(value)])
        args.extend(['encaplimit', str(values['encaplimit']),
                     'allow-localremote' if values['allow-localremote'] else 'noallow-localremote'])
    else:
        args.extend(['tos', hex(values['tos']), 'pmtudisc' if values['pmtudisc'] else 'nopmtudisc'])
        if kind in GRE_KINDS:
            args.append('ignore-df' if values['ignore-df'] else 'noignore-df')
    return args


def gre_key_fields(desired, ipv6):
    # The kernel uses endpoints and input key for demultiplexing. Supply them
    # together so this update cannot claim a different, existing unkeyed tunnel.
    fields = {}
    for direction in ('i', 'o'):
        key = desired[direction + 'key']
        flags = 0x2000 if key is not None else 0
        if desired[direction + 'csum']:
            flags |= 0x8000
        if desired[direction + 'seq']:
            flags |= 0x1000
        fields[direction + 'key'] = int(IPv4Address(key)) if key is not None else 0
        # pyroute2's IPv4 GRE codec encodes network order; its IPv6 codec uses uint16.
        fields[direction + 'flags'] = htons(flags) if ipv6 else flags
    return fields


def clear_underlay(kernel, device, kind, desired):
    """A zero lower-link index releases the binding; iproute2 dev requires a name."""
    ipv6 = kind.startswith('ip6')
    local = desired['local']
    if local == 'any':
        local = '::' if ipv6 else '0.0.0.0'
    fields = {'link': 0, 'remote': desired['remote'], 'local': local}
    prefix = kind
    if kind in MODES:
        fields['proto'] = MODE_PROTOCOL[desired['mode']]
    else:
        prefix = 'ip6gre' if ipv6 else 'gre'
        fields.update(gre_key_fields(desired, ipv6))
    if not ipv6:
        fields['pmtudisc'] = int(desired['pmtudisc'])
    kernel.ipr.link('set', index=device['ifindex'], kind=kind,
                    **{prefix + '_' + key: value for key, value in fields.items()})


def verify_mode_change(name, kind, current, desired):
    # IPv4 IPIP accepts changelink but only assigns its payload protocol at creation.
    if kind == 'ipip' and current['mode'] != desired['mode']:
        raise ValidationError(f'{name}: IPIP mode cannot change in place; delete and commit the tunnel before recreating it')


def configure(kernel, name, kind, desired):
    device = query('ip', '-j', '-d', 'link', 'show', 'dev', name)[0]
    current = observed(kind, device['linkinfo']['info_data'])
    if current == desired:
        return False
    verify_mode_change(name, kind, current, desired)

    # Linux checks the old ignore-DF flag before permitting PMTU discovery to be enabled.
    if current.get('ignore-df') and desired.get('pmtudisc'):
        write('ip', 'link', 'set', 'dev', name, 'type', kind, 'nopmtudisc', 'noignore-df')
    if current['dev'] and not desired['dev']:
        clear_underlay(kernel, device, kind, desired)
    write('ip', 'link', 'set', 'dev', name, *arguments(kind, desired))
    return True
