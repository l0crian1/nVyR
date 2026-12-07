#!/usr/bin/env python3
"""Inspect FRR policy-routing maps, ingress interfaces and next-hop groups."""

from nvyr import opmode
from nvyr.helpers import vtysh


@opmode.command
def show(line: str):
    return vtysh.show(vtysh.command_words(line, 'pbr.nvyr.op', 'show'))


if __name__ == '__main__':
    opmode.run()
