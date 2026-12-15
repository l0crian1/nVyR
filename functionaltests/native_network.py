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


def peer(namespace, *args):
    return cmd(['ip', 'netns', 'exec', namespace, *args])


@contextmanager
def veth_underlay(native_namespace, host, remote, ipv4, ipv6):
    """A point-to-point dual-stack link to an independent receiver."""
    cmd(['ip', 'link', 'add', host, 'type', 'veth', 'peer', 'name', remote, 'netns', native_namespace])
    try:
        for ns, name, suffix in ((None, host, 1), (native_namespace, remote, 2)):
            ip = ['ip', '-n', ns] if ns else ['ip']
            cmd([*ip, 'link', 'set', name, 'up'])
            cmd([*ip, 'address', 'add', f'{ipv4}{suffix}/30', 'dev', name])
            cmd([*ip, 'address', 'add', f'{ipv6}{suffix}/64', 'dev', name, 'nodad'])
        yield native_namespace
    finally:
        cmd(['ip', 'link', 'del', host])


def peer_tunnel(namespace, name, vni, local, remote, subnet):
    peer(namespace, 'ip', 'link', 'add', name, 'type', 'vxlan', 'id', str(vni), 'dstport', '4789',
         'local', local, 'remote', remote)
    peer(namespace, 'ip', 'link', 'set', name, 'up')
    peer(namespace, 'ip', 'address', 'add', subnet + '.2/24', 'dev', name)
