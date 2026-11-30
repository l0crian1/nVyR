"""Module-lived namespaces for native operational views with no configd ownership."""

from contextlib import closing, contextmanager
import uuid

import pytest
from pyroute2 import netns

from nvyr.helpers import interface_ip
from nvyr.helpers.dhcp import DHCP
from nvyr.helpers.link_manager import Manager
from nvyr.helpers.netlink import Kernel
from nvyr.helpers.process import cmd


@contextmanager
def network_namespace():
    name = 'nvyr-op-' + uuid.uuid4().hex[:10]
    cmd(['ip', 'netns', 'add', name])
    try:
        yield name
    finally:
        cmd(['ip', 'netns', 'delete', name])


@pytest.fixture(scope='module')
def native_namespace():
    """Keep kernel objects alive across compatible observations, then remove once."""
    with network_namespace() as name:
        yield name


@contextmanager
def managed_links(namespace, directory):
    """Exercise the production link manager with its own devices, policy and journal."""
    netns.pushns(namespace)
    try:
        with closing(Kernel()) as kernel:
            kernel.ip_controller = interface_ip.Controller(secret=directory / 'secret', profile=directory / 'sysctl.conf')
            yield Manager(kernel, DHCP(directory / 'dhcp'), directory / 'state')
    finally:
        netns.popns()
