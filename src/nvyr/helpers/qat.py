"""Discover QuickAssist PCI functions and manage the kernel crypto drivers."""

from dataclasses import dataclass
from pathlib import Path
import sys

from nvyr.errors import RouterError
from nvyr.helpers.process import cmd


PCI = Path('/sys/bus/pci')
MODULES = Path('/sys/module')
DEBUG = Path('/sys/kernel/debug')

# Physical and virtual function IDs exported by the bundled kernel modules.
MODELS = {
    '8086:19E2': ('C3xxx', 'qat_c3xxx'),
    '8086:19E3': ('C3xxx VF', 'qat_c3xxxvf'),
    '8086:37C8': ('C62x', 'qat_c62x'),
    '8086:37C9': ('C62x VF', 'qat_c62xvf'),
    '8086:0435': ('DH895xCC', 'qat_dh895xcc'),
    '8086:0443': ('DH895xCC VF', 'qat_dh895xccvf'),
}


@dataclass(frozen=True)
class Device:
    address: str
    pci_id: str
    model: str
    module: str
    driver: str

    @property
    def ready(self):
        return self.driver == self.module.removeprefix('qat_')

    def counters(self):
        if not self.ready:
            return None
        path = DEBUG / f'qat_{self.driver}_{self.address}' / 'fw_counters'
        try:
            lines = path.read_text().splitlines()
        except FileNotFoundError:
            return None
        if len(lines) < 2:
            return None
        requests = responses = 0
        for line in lines[1:]:
            _, sent, received = line.split()
            requests += int(sent)
            responses += int(received)
        return requests, responses


def devices():
    result = []
    for entry in sorted((PCI / 'devices').glob('*')):
        try:
            attributes = dict(line.split('=', 1) for line in (entry / 'uevent').read_text().splitlines())
        except FileNotFoundError:
            continue
        pci_id = attributes.get('PCI_ID', '')
        if pci_id in MODELS:
            model, module = MODELS[pci_id]
            result.append(Device(entry.name, pci_id, model, module, attributes.get('DRIVER', '')))
    return result


def loaded_modules():
    return sorted({module for _, module in MODELS.values() if (MODULES / module).is_dir()})


def require_idle(modules):
    for module in modules:
        refcount = MODULES / module / 'refcnt'
        # Each active hardware user pins the PCI module until its transform is released.
        if refcount.exists() and int(refcount.read_text()) > 0:
            raise RouterError(f'QAT is busy ({module}). Release the tunnels or other crypto users holding the device, then retry.')


def configure(enabled):
    if enabled:
        for module in sorted({d.module for d in devices()}):
            cmd(['modprobe', module])
        for device in devices():
            if not device.driver:
                # A previous failed probe (for example missing firmware) can leave the module loaded.
                (PCI / 'drivers_probe').write_text(device.address)
        active = devices()
        for device in active:
            if not device.ready:
                raise RouterError(f'QAT device {device.address} did not bind to {device.module}. Check its driver and firmware.')
        if active:
            from nvyr.helpers.qat_crypto import prefer_esp_transforms
            prefer_esp_transforms()
    else:
        loaded = loaded_modules()
        require_idle(loaded)
        for module in loaded:
            cmd(['rmmod', module])


if __name__ == '__main__':
    if sys.argv[1:] not in (['enable'], ['disable']):
        sys.exit('Expected enable or disable')
    try:
        configure(sys.argv[1] == 'enable')
    except (OSError, RouterError) as error:
        sys.exit(str(error))
