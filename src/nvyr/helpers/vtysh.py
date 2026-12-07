"""Schema-approved FRR operational commands, preserving native token order."""

import json
import re

from nvyr.errors import ParseError
from nvyr.helpers.process import CommandError, cmd
from nvyr.lexer import split_pipeline
from nvyr.schema import Schema, resolve_word


def command_words(line, script, operation):
    """Resolve a complete command owned by this script without moving arguments."""
    schema = Schema.bundled('operational')
    tokens = split_pipeline(line)[0]
    if tokens and resolve_word(tokens[0].value, [*schema.root['children'], 'run']) == 'run':
        tokens = tokens[1:]

    cursor = schema.operational(tokens)
    command = cursor.node.get('command', {})
    if (not isinstance(command, dict)
            or command.get('argv') != [script, operation, '@line']
            or cursor.expect in {'tag', 'value'} and not cursor.node.get('optional_value')):
        raise ParseError(f'Expected a complete {operation} command')

    return schema.command_path(cursor.path)


def clear(words):
    """Execute one schema-approved peer or policy-counter reset."""
    bgp = tuple(words[:2]) == ('clear', 'bgp') and len(words) >= 3
    route_map = tuple(words[:3]) == ('clear', 'route-map', 'counters') and len(words) in {3, 4}
    ospf = tuple(words[:3]) in {('clear', 'ip', 'ospf'), ('clear', 'ipv6', 'ospf6')} and len(words) >= 4
    rip = tuple(words[:3]) in {('clear', 'ip', 'rip'), ('clear', 'ipv6', 'ripng')} and (
        len(words) == 3 or len(words) == 5 and words[3] == 'vrf')
    isis = tuple(words[:3]) == ('clear', 'isis', 'vrf') and len(words) in {5, 6} and words[4] == 'neighbor'
    openfabric = tuple(words[:3]) == ('clear', 'openfabric', 'neighbor') and len(words) in {3, 4}
    ldp = tuple(words[:4]) == ('clear', 'mpls', 'ldp', 'neighbor') and len(words) in {4, 5}
    evpn = tuple(words[:4]) == ('clear', 'evpn', 'dup-addr', 'vni') and (
        len(words) == 5 or len(words) == 7 and words[5] in {'mac', 'ip'})
    bfd = tuple(words[:2]) == ('clear', 'bfd') and 'peer' in words and words[-1] == 'counters'
    if (not (bfd or bgp or route_map or ospf or rip or isis or openfabric or ldp or evpn)
            or any(not isinstance(word, str)
                   or not (bgp and word == '*') and not re.fullmatch(r'[a-zA-Z0-9_.:/%-]+', word)
                   for word in words)):
        raise ValueError('Expected a single FRR clear bfd, bgp, ospf, isis, openfabric, rip, ripng, evpn, mpls ldp, or route-map counters command')

    return cmd(['vtysh', '-c', ' '.join(words)])


def show(words, *, raw=False):
    """Return FRR's text or JSON without changing its output structure.

    Callers resolve their command through the operational schema first. Tokens
    remain a single vtysh command; shell execution and embedded commands are
    never accepted.
    """
    if (not words or words[0] != 'show'
            or any(not isinstance(word, str) or not re.fullmatch(r'[a-zA-Z0-9_.:/%-]+', word)
                   for word in words)):
        raise ValueError('Expected a single FRR show command')

    command = ' '.join(words)
    if raw:
        command += ' json'

    output = cmd(['vtysh', '-c', command])
    if raw:
        try:
            json.loads(output)
        except ValueError as error:
            raise CommandError('FRR did not return valid JSON for this command.') from error

    return output
