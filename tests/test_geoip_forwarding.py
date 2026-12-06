"""Exercise country/ASN unions with real IPv4 and IPv6 forwarding in private namespaces."""

from contextlib import ExitStack
from dataclasses import replace
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from time import monotonic, sleep
from types import SimpleNamespace

import pytest

from nvyr.config_scripts import firewall
from nvyr.helpers import geoip, nftables, nftables_lifecycle
from nvyr.schema import Schema
from tests.lifecycle import RuntimeEngine, firewall_context


@pytest.mark.skipif(os.environ.get('NVYR_NETWORK_TEST') != '1', reason='requires private network namespaces')
@pytest.mark.parametrize('hook', ['routed', 'bridge'])
def test_mixed_geoip_forwarding(hook):
    if hook == 'bridge':
        probe = subprocess.run(['unshare', '--net', 'nft', 'add', 'table', 'bridge', 'probe'],
                               capture_output=True, text=True, env=dict(os.environ, LC_ALL='C'))
        if 'Operation not supported' in probe.stderr:
            pytest.skip('Host kernel has no nftables bridge family')
        probe.check_returncode()

    subprocess.run(['unshare', '--net', sys.executable, __file__, hook], check=True, timeout=90)


def endpoint(stack, name):
    process = stack.enter_context(subprocess.Popen(['unshare', '--net', 'sleep', '80']))
    stack.callback(process.terminate)
    # Wait for unshare to enter its namespace before moving the veth.
    deadline = monotonic() + 5
    while os.stat(f'/proc/{process.pid}/ns/net').st_ino == os.stat('/proc/self/ns/net').st_ino:
        if monotonic() >= deadline:
            raise TimeoutError(f'Creating namespace for {name}')
        sleep(0.01)
    remote = ['nsenter', '-t', str(process.pid), '-n']
    subprocess.run(['ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', str(process.pid)], check=True)
    subprocess.run(['ip', 'link', 'set', name, 'up'], check=True)
    subprocess.run([*remote, 'ip', 'link', 'set', 'eth0', 'up'], check=True)
    return remote


def topology(stack, hook):
    left = endpoint(stack, 'left')
    right = endpoint(stack, 'right')
    subnet = 1 if hook == 'bridge' else 2
    if hook == 'bridge':
        subprocess.run(['ip', 'link', 'add', 'br0', 'type', 'bridge'], check=True)
        for dev in ('left', 'right'):
            subprocess.run(['ip', 'link', 'set', dev, 'master', 'br0'], check=True)
        subprocess.run(['ip', 'link', 'set', 'br0', 'up'], check=True)
    else:
        for family in ('ipv4/ip_forward', 'ipv6/conf/all/forwarding'):
            Path('/proc/sys/net', family).write_text('1')
        for i, dev in enumerate(('left', 'right'), 1):
            subprocess.run(['ip', 'addr', 'add', f'198.18.{i}.1/24', 'dev', dev], check=True)
            subprocess.run(['ip', 'addr', 'add', f'fd00:{i}::1/64', 'dev', dev, 'nodad'], check=True)

    for host in (2, 3, 4):
        subprocess.run([*left, 'ip', 'addr', 'add', f'198.18.1.{host}/24', 'dev', 'eth0'], check=True)
        subprocess.run([*left, 'ip', 'addr', 'add', f'fd00:1::{host}/64', 'dev', 'eth0', 'nodad'], check=True)
    subprocess.run([*right, 'ip', 'addr', 'add', f'198.18.{subnet}.10/24', 'dev', 'eth0'], check=True)
    subprocess.run([*right, 'ip', 'addr', 'add', f'fd00:{subnet}::10/64', 'dev', 'eth0', 'nodad'], check=True)
    if hook == 'routed':
        for i, remote in enumerate((left, right), 1):
            for family, gateway in (('-4', f'198.18.{i}.1'), ('-6', f'fd00:{i}::1')):
                subprocess.run([*remote, 'ip', family, 'route', 'add', 'default', 'via', gateway], check=True)
    return left, subnet


def feed_payloads(asn):
    return {'country': b'198.18.1.2,198.18.1.2,MX\nfd00:1::2,fd00:1::2,CA\n',
            'asn': f'198.18.1.3,198.18.1.3,{asn},Example\nfd00:1::3,fd00:1::3,{asn},Example\n'.encode()}


def seed(dataset, payload):
    metadata = {'release': 'test', 'sha1': hashlib.sha1(payload).hexdigest()}
    dataset.directory.mkdir(exist_ok=True, parents=True)
    dataset.database(metadata).write_bytes(gzip.compress(payload))
    dataset.record('downloaded', metadata)
    return metadata


def scenario(hook, stack, directory):
    left, subnet = topology(stack, hook)

    def traffic(host, allowed, *, wait_ready=False):
        for source, dest in ((f'198.18.1.{host}', f'198.18.{subnet}.10'), (f'fd00:1::{host}', f'fd00:{subnet}::10')):
            deadline = monotonic() + 6
            while True:
                probe = subprocess.run([*left, 'ping', '-I', source, '-c', '1', '-W', '1', dest], capture_output=True)
                if not wait_ready or probe.returncode != 1 or monotonic() >= deadline:
                    break
            assert probe.returncode == (0 if allowed else 1), (source, dest, probe.stdout, probe.stderr)

    manager = geoip.Manager(directory / 'geoip')
    for name, payload in feed_payloads(13335).items():
        seed(manager.datasets[name], payload)

    tree = {'firewall': {'group': {'address-group': {}}}}
    for number, family in enumerate(('ipv4', 'ipv6'), 1):
        tree['firewall']['group']['address-group'][family] = {'EDGE': {'geoip': {'asn': ['13335'], 'region': ['us-canada-mexico']}}}
        selector = {'source-address-group': 'EDGE'}
        action = {family: selector} if hook == 'bridge' else selector
        target = tree['firewall'].setdefault('bridge' if hook == 'bridge' else family, {})
        chain = target.setdefault('forward', {'filter': {'rule': {}}})
        chain['filter']['rule'][str(number)] = dict(action, action='drop', counter={})

    schema = Schema.bundled()
    schema.validate_configuration(tree)
    effective = schema.defaults(tree)
    ctx = replace(firewall_context(effective, {}, 'firewall', ('firewall',), recovery=True,
                                   previous_effective={}), state_directory=directory)
    firewall.verify(effective, ctx)
    # Establish reachability after link-local DAD and neighbor discovery.
    traffic(2, True, wait_ready=True)
    traffic(3, True, wait_ready=True)
    rendered = firewall.generate(effective, ctx)
    rebuild = nftables_lifecycle.plan(ctx, nftables.manager)['rebuild']
    manager.apply(rendered['rules'], ctx, rebuild, bridge_rebuild=rendered['bridge-rebuild'])
    traffic(2, False)
    traffic(3, False)
    traffic(4, True)

    changed = seed(manager.datasets['asn'], feed_payloads(65000)['asn'])
    manager.datasets['asn'].download = lambda validate: changed
    country = manager.datasets['country']
    country.download = lambda validate: country.metadata('active')
    engine = RuntimeEngine(running=tree, mutex=threading.RLock(), store=SimpleNamespace(directory=directory),
                           busy=False, unhealthy=False)
    assert 'refreshed 2' in manager.update(engine)['text']
    traffic(3, True)
    traffic(2, False)


if __name__ == '__main__':
    with ExitStack() as stack, tempfile.TemporaryDirectory() as directory:
        scenario(sys.argv[1], stack, Path(directory))
