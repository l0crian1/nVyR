#!/usr/bin/env python3
"""QuickAssist device inventory and firmware statistics."""

from tabulate import tabulate

from nvyr import opmode
from nvyr.errors import OperationalError
from nvyr.helpers import qat
from nvyr.op_scripts.services import running_configuration
from nvyr.tree import MISSING, lookup


@opmode.command
def show(device: str = '', detail: bool = False, statistics: bool = False):
    enabled = lookup(running_configuration(), ('system', 'acceleration', 'qat')) is not MISSING
    heading = 'Configured: ' + ('enabled' if enabled else 'disabled')
    devices = [item for item in qat.devices() if not device or item.address == device]
    if not devices:
        if device:
            raise OperationalError(f'No supported QAT device at {device}.')
        return heading + '\nNo QAT devices detected.'

    rows = []
    if statistics:
        headers = ['PCI address', 'Requests', 'Responses']
        for item in devices:
            totals = item.counters()
            rows.append([item.address, *(totals if totals is not None else ('—', '—'))])
    else:
        headers = ['PCI address', 'Model', 'Driver', 'State']
        if detail:
            headers.extend(['PCI ID', 'NUMA node'])
        for item in devices:
            row = [item.address, item.model, item.driver or '—', 'Ready' if item.ready else 'Inactive']
            if detail:
                row.extend([item.pci_id, (qat.PCI / 'devices' / item.address / 'numa_node').read_text().strip()])
            rows.append(row)
    return heading + '\n' + tabulate(rows, headers=headers, disable_numparse=True)


if __name__ == '__main__':
    opmode.run()
