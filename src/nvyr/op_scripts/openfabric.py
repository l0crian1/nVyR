#!/usr/bin/env python3
"""OpenFabric state and adjacency resets."""

from nvyr import opmode
from nvyr.helpers import vtysh


@opmode.command
def show(line: str):
    words = list(vtysh.command_words(line, 'openfabric.nvyr.op', 'show'))
    if len(words) == 2:
        words.append('summary')
    return vtysh.show(words)


@opmode.command
def clear(line: str):
    return vtysh.clear(vtysh.command_words(line, 'openfabric.nvyr.op', 'clear'))


if __name__ == '__main__':
    opmode.run()
