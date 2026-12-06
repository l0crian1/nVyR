#!/usr/bin/env python3
"""Inspect and control managed IKEv2 connections."""

import json
from ipaddress import IPv4Address
import re

from nvyr import opmode
from nvyr.errors import OperationalError
from nvyr.helpers import ipsec
from nvyr.helpers.process import cli_cmd, cmd


def native(*arguments):
    result = cli_cmd(['swanctl', *arguments])
    if result.returncode:
        raise OperationalError(result.stderr.strip() or result.stdout.strip() or 'strongSwan command failed')
    return result.stdout.rstrip()


@opmode.command
def peers(peer: str = ''):
    listing = native('--list-conns')
    if not peer:
        return listing or 'No loaded IPsec connections.'
    for block in re.split(r'\n(?=\S)', listing):
        if block.startswith(peer + ':'):
            return block
    return f'No loaded connection for {peer}.'


def associations(peer):
    return native('--list-sas', *(['--ike', peer] if peer else []))


@opmode.command
def ike(peer: str = ''):
    blocks = re.split(r'\n(?=\S)', associations(peer))
    summaries = [re.split(r'^\s+\S+: #\d+, reqid ', block, maxsplit=1, flags=re.MULTILINE)[0].rstrip()
                 for block in blocks if block]
    return '\n'.join(summaries) or 'No active IKE security associations.'


@opmode.command
def children(peer: str = ''):
    return associations(peer) or 'No active security associations.'


@opmode.command
def policies(interface: str = ''):
    listing = cmd(['ip', '-s', 'xfrm', 'policy', 'list']).strip()
    if interface:
        link = json.loads(cmd(['ip', '-d', '-j', 'link', 'show', 'dev', interface]))[0]
        device = link.get('linkinfo', {})
        data = device.get('info_data', {})
        blocks = re.split(r'\n(?=src )', listing)
        if device.get('info_kind') == 'xfrm':
            value = int(str(data['if_id']), 0)
            blocks = [b for b in blocks if re.search(rf'\bif_id {value:#x}\b', b)]
        elif device.get('info_kind') in ('vti', 'vti6'):
            marks = {d: int(IPv4Address(data[k])) for d, k in [('in', 'ikey'), ('fwd', 'ikey'), ('out', 'okey')]}
            blocks = [b for b in blocks if any(re.search(rf'\bdir {d}\b', b) and
                      re.search(rf'\bmark {mark:#x}\b', b) for d, mark in marks.items())]
        else:
            raise OperationalError(f'{interface} is not a routed IPsec interface')
        listing = '\n'.join(blocks)
    return listing or 'No matching IPsec policies.'


@opmode.command
def reset(peer, child: str = ''):
    return native('--terminate', '--child', peer + '@' + child) if child else native('--terminate', '--ike', peer)


@opmode.command
def rekey(peer, child: str = ''):
    return native('--rekey', '--child', peer + '@' + child) if child else native('--rekey', '--ike', peer)


@opmode.command
def restart():
    if not (ipsec.RUNTIME / 'current/swanctl.conf').is_file():
        raise OperationalError('No enabled IPsec peers are configured')
    cmd(['systemctl', 'restart', ipsec.SERVICE])
    return 'IPsec restarted and configuration loaded.'


if __name__ == '__main__':
    opmode.run()
