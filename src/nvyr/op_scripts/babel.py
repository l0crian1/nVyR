#!/usr/bin/env python3
"""Native Babel operational displays."""

from nvyr import opmode
from nvyr.helpers import vtysh


@opmode.command
def show(line: str):
    return vtysh.show(vtysh.command_words(line, 'babel.nvyr.op', 'show'))


if __name__ == '__main__':
    opmode.run()
