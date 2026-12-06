"""System-wide opt-in for Intel QuickAssist kernel acceleration."""

from nvyr.errors import Warning
from nvyr.helpers import qat
from nvyr.helpers.process import cmd
from nvyr.tree import MISSING, lookup


def get_config(context):
    return lookup(context.effective, ('system', 'acceleration', 'qat')) is not MISSING


def verify(enabled, context):
    # A live crypto transform pins its PCI driver. Reject deletion before touching any device.
    if not enabled:
        qat.require_idle(qat.loaded_modules())


def generate(enabled, context):
    return enabled


def apply(enabled, context):
    if enabled and not qat.devices():
        context.report(Warning('No supported Intel QuickAssist devices detected.'))
        return
    if not enabled and not qat.loaded_modules():
        return
    # configd protects kernel modules. Run this fixed driver operation in the host manager.
    cmd(['systemd-run', '--quiet', '--wait', '--pipe', '--collect', '--service-type=exec',
         '/usr/bin/python3', '-I', '-m', 'nvyr.helpers.qat', 'enable' if enabled else 'disable'])
