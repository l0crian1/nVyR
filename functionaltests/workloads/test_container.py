"""Batch-created container runtime scenarios: one setup and one final cleanup.

Tests device access, hostname, exec, tmpfs, environment, DNS, mounts, resource
limits, IPv4/IPv6 networking, operational views, failure restart and replacement.
Each case owns a separate workload; mutations cannot restart another case's
container. Networks are shared except for MTU, VRF and address-family scenarios.
Incompatible: deleting the whole container tree or changing the shared bridge.
"""

import json
from pathlib import Path
import socket
from uuid import uuid4

import pytest


if __name__ == "__main__":
    import sys

    raise SystemExit(pytest.main([__file__, "-v", "-s", *sys.argv[1:]]))

from functionaltests.container_scenarios import container_socket, namespace_socket
from nvyr.helpers.process import cmd, rc_cmd
from nvyr.op_scripts import containers as container_commands
from smoketests.assertions import (
    assert_equal, assert_in, assert_not_in, assert_not_equal, assert_container_running,
    assert_container_restarted, assert_raises,
)


def test_container_device():
    """Device destinations can differ from their source and expose a real device."""
    cmd(['podman', 'exec', 'CTDEVICE', 'sh', '-c', 'test -c /dev/test-null && echo test >/dev/test-null'])


def test_container_hostname():
    """A container-specific hostname reaches the process without changing the router hostname."""
    assert_equal(cmd(['podman', 'exec', 'CTHOST', 'hostname']).strip(), 'smoke-container')


def test_connect_container_command():
    """The installed worker runs quoted commands inside the container and returns failures."""
    output = cmd(['containers.nvyr.op', 'connect', 'CTCONNECT', '--send-command',
                  'printf "container: "; hostname'])
    assert_in('container: smoke-container', output)
    status, output = rc_cmd(['containers.nvyr.op', 'connect', 'CTCONNECT', '--send-command', 'exit 7'])
    assert_equal(status, 7)


def test_container_tmpfs():
    """Temporary storage has the configured capacity and disappears with its container."""
    mounts = cmd(['podman', 'exec', 'CTTMPFS', 'cat', '/proc/mounts'])
    assert_in(' /scratch tmpfs ', mounts)
    assert_in('size=8192k', mounts)


def test_container_environment_file():
    """An environment file provides defaults while explicit variables override its values."""
    environment = cmd(['podman', 'exec', 'CTENV', 'env']).splitlines()
    assert_in('SMOKE_FILE=from-file', environment)
    assert_in('SMOKE_OVERRIDE=explicit', environment)


def test_disable_and_reenable(config):
    """Disabling removes the runtime instance; enabling recreates it from configuration."""
    config.set('set container name CTDISABLE disable')
    config.commit()
    containers = json.loads(cmd(['podman', 'ps', '-a', '--format=json']))
    assert_not_in('CTDISABLE', [name for entry in containers for name in entry['Names']])
    config.delete('delete container name CTDISABLE disable')
    config.commit()
    container = assert_container_running('CTDISABLE')
    assert_equal(container['State']['Running'], True)


def test_network_dns_alias():
    """Aardvark resolves a configured attachment alias to the container address."""
    output = cmd(['podman', 'exec', 'CTDNS', 'nslookup', 'smoke-service'])
    assert_in('198.18.230.10', output)


def test_environment_literal_values():
    """Shell and systemd metacharacters remain literal environment values."""
    assert_in('SMOKE_LITERAL=$HOME %n two words',
              cmd(['podman', 'exec', 'CTLITERAL', 'env']).splitlines())


def test_restart_after_failure():
    """Systemd restarts a failed workload under the default on-failure policy."""
    previous = assert_container_running('CTFAIL')['Id']
    cmd(['podman', 'kill', '--signal=KILL', 'CTFAIL'])
    assert_container_restarted('CTFAIL', previous)


def test_unrelated_commit_preserves_workload(config):
    """Adding an unused network must not restart an unchanged container."""
    previous = assert_container_running('CTKEEP')['Id']

    config.set('set container network CTUNUSED subnet 198.18.234.0/24')
    config.commit()
    assert_equal(assert_container_running('CTKEEP')['Id'], previous)


def test_network_edit_recreates_attached_workload(config):
    """A bridge MTU change recreates attached containers with the new link settings."""
    previous = assert_container_running('CTNETEDIT')['Id']

    config.set('set container network CTEDITNET mtu 1400')
    config.commit()
    assert_not_equal(assert_container_running('CTNETEDIT')['Id'], previous)
    link = json.loads(cmd(['ip', '-j', 'link', 'show', 'dev', 'pd-CTNETEDIT-0']))[0]
    assert_equal(link['mtu'], 1400)


def test_persistent_volume_survives_recreation(config, container_scenario):
    """Persistent contents survive replacement; a read-only remount rejects writes."""
    directory = container_scenario["volume"]
    assert_equal(directory.stat().st_uid, 0)
    assert_equal(directory.stat().st_gid, 0)
    assert_equal(directory.stat().st_mode & 0o777, 0o750)
    cmd(['podman', 'exec', 'CTVOLUME', 'sh', '-c', 'echo persistent >/data/value'])
    assert_equal((Path(directory) / 'value').read_text().strip(), 'persistent')
    config.set('set container name CTVOLUME volume DATA read-only')
    config.commit()

    assert_container_running('CTVOLUME')
    assert_equal(cmd(['podman', 'exec', 'CTVOLUME', 'cat', '/data/value']).strip(), 'persistent')
    status, output = rc_cmd(['podman', 'exec', 'CTVOLUME', 'sh', '-c', 'echo changed >/data/value'])
    assert_not_equal(status, 0, msg=output)
    assert_equal((Path(directory) / 'value').read_text().strip(), 'persistent')


def test_absolute_file_mount(container_scenario):
    """Restart resolves an atomically replaced host file and keeps it read-only."""
    source = container_scenario['hostfile']
    read_file = ['podman', 'exec', 'CTVOLUME', 'cat', '/host-name']
    assert_equal(cmd(read_file), source.read_text())

    replacement = source.with_suffix('.new')
    replacement.write_text('replacement host file\n')
    replacement.replace(source)
    container_commands.restart('CTVOLUME')

    assert_equal(cmd(read_file), source.read_text())
    status, output = rc_cmd(['podman', 'exec', 'CTVOLUME', 'sh', '-c', 'echo changed >/host-name'])
    assert_not_equal(status, 0, msg=output)


def test_show_containers():
    """Summary and detail show the running workload without exposing its environment."""
    assert_in('CTSHOW', container_commands.show())
    details = container_commands.show(name='CTSHOW', detail=True)
    assert_in('Running', details)
    assert_in('512.0 MiB', details)
    assert_not_in('do-not-display-this', details)
    records = json.loads(container_commands.show(name='CTSHOW', raw=True))
    assert_equal(len(records), 1)
    assert_equal(records[0]['managed'], True)
    assert_equal(records[0]['command'][0], 'sh')


def test_show_disabled_container():
    """A configured disabled workload remains visible even without a native container."""
    records = json.loads(container_commands.show(name='CTDISABLED', raw=True))
    assert_equal(records[0]['state'], 'Disabled')
    assert_equal(records[0]['id'], None)


def test_show_container_network_inventory():
    """The scoped network view correlates the bridge, VRF and assigned container address."""
    record = json.loads(container_commands.networks(name='CTVRFNET', raw=True))[0]
    assert_equal(record['interface'], 'pd-CTVRFNET')
    assert_equal(record['vrf'], 'CTVRF')
    assert_equal(record['subnets'][0]['gateway'], '198.18.235.1')
    assert_equal(record['attachments'][0]['container'], 'CTNETVIEW')
    assert_in('198.18.235.10/24', record['attachments'][0]['addresses'])
    assert_in('pd-CTVRFNET', container_commands.networks())


def test_show_container_image_inventory():
    """Image users are correlated by content ID, including tagged aliases."""
    identifier = assert_container_running('CTIMAGES')['Image'].removeprefix('sha256:')
    images = json.loads(container_commands.images(raw=True))
    record = next(item for item in images if item['id'].removeprefix('sha256:') == identifier)
    assert_in('CTIMAGES', record['containers'])
    assert_in('CTIMAGES', container_commands.images())


def test_show_container_statistics():
    """One snapshot reports actual cgroup accounting for the selected workload."""
    records = json.loads(container_commands.statistics(name='CTSTATS', raw=True))
    assert_equal(len(records), 1)
    assert_equal(records[0]['name'], 'CTSTATS')
    assert_in('%', records[0]['cpu_percent'])
    assert_in('/', records[0]['mem_usage'])
    assert_in('CTSTATS', container_commands.statistics())


def test_restart_container(config):
    """Moving a local tag leaves the workload alone until a single managed restart."""
    original = config.get_config()['container']['name']['CTRESTART']['image']
    old_image = assert_container_running('CTRESTART')['Image']
    tag = f'localhost/nvyr-restart-{uuid4().hex}:latest'
    cmd(['podman', 'tag', old_image, tag])
    try:
        config.set(f'set container name CTRESTART image {tag}')
        config.commit()
        previous = assert_container_running('CTRESTART')
        child = assert_container_running('CTNETCHILD')
        observer = assert_container_running('CTOBSERVER')
        configuration = config.get_config()
        updated = cmd(['podman', 'commit', '--quiet', '--change', 'LABEL test=restart', 'CTRESTART', tag]).strip()
        assert_not_equal(updated, old_image)
        assert_equal(assert_container_running('CTRESTART')['Id'], previous['Id'])

        container_commands.restart('CTRESTART')

        assert_container_restarted('CTRESTART', previous['Id'])
        current = assert_container_running('CTRESTART')
        assert_equal(current['Image'], updated)
        assert_equal(current['State']['Health']['Status'], 'healthy')
        assert_container_restarted('CTNETCHILD', child['Id'])
        assert_container_restarted('CTOBSERVER', observer['Id'])
        with container_socket('CTRESTART') as listener, container_socket('CTNETCHILD') as client:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            client.connect(listener.getsockname())
            connection, _ = listener.accept()
            with connection:
                client.sendall(b'vpn')
                assert_equal(connection.recv(3), b'vpn')
        assert_equal(config.get_config(), configuration)
        with assert_raises(SystemExit) as error:
            container_commands.remove(updated)
        assert_equal(error.value.code, 1)
    finally:
        config.set(f'set container name CTRESTART image {original}')
        config.commit()
        container_commands.remove(tag)


def test_restart_disabled_container_rejected():
    """The operational restart cannot bypass a disabled configuration."""
    with assert_raises(SystemExit) as error:
        container_commands.restart('CTNOREST')
    assert_equal(error.value.code, 1)
    assert_equal(json.loads(container_commands.show(name='CTNOREST', raw=True))[0]['state'], 'Disabled')


def test_container_capability(config):
    """Check granted capabilities, dropping defaults, and restoring the image's normal policy."""
    cmd(['podman', 'exec', 'CTCAP', 'ip', 'link', 'add', 'test0', 'type', 'dummy'])
    link = json.loads(cmd(['podman', 'inspect', 'CTCAP']))[0]
    assert_in('CAP_NET_ADMIN', link['EffectiveCaps'])
    status = cmd(['podman', 'exec', 'CTCAP', 'cat', '/proc/1/status'])
    assert_in('NoNewPrivs:\t1', status)

    config.set('set container name CTCAP capability none')
    config.commit()
    restricted = assert_container_running('CTCAP')
    assert restricted['EffectiveCaps'] == restricted['BoundingCaps'] == ['CAP_NET_ADMIN']

    config.delete('delete container name CTCAP capability net-admin')
    config.commit()
    dropped = assert_container_running('CTCAP')
    assert not dropped['EffectiveCaps'] and not dropped['BoundingCaps']

    config.delete('delete container name CTCAP capability none')
    config.set('set container name CTCAP capability net-admin')
    config.delete('delete container name CTCAP no-new-privileges')
    config.commit()
    restored = assert_container_running('CTCAP')
    assert set(restored['EffectiveCaps']) == set(link['EffectiveCaps'])
    assert set(restored['BoundingCaps']) == set(link['BoundingCaps'])
    assert 'NoNewPrivs:\t0' in cmd(['podman', 'exec', 'CTCAP', 'cat', '/proc/1/status'])


def test_container_identity(config):
    """Explicit IDs, a group-only override, and image defaults reach the running process."""
    assert cmd(['podman', 'exec', 'CTIDENTITY', 'id', '-u']).strip() == '1234'
    assert cmd(['podman', 'exec', 'CTIDENTITY', 'id', '-g']).strip() == '5678'

    config.set('set container name CTIDENTITY uid auto')
    config.commit()
    group_only = assert_container_running('CTIDENTITY')
    image = json.loads(cmd(['podman', 'image', 'inspect', group_only['Image']]))[0]
    image_user = image['Config'].get('User') or ''
    user = image_user.split(':', 1)[0] or '0'
    assert group_only['Config']['User'] == f'{user}:5678'
    assert cmd(['podman', 'exec', 'CTIDENTITY', 'id', '-g']).strip() == '5678'

    config.set('set container name CTIDENTITY gid auto')
    config.commit()
    assert assert_container_running('CTIDENTITY')['Config']['User'] == image_user


def test_ipv6_static_attachment():
    """An IPv6 attachment receives its configured address and named host veth."""
    container = assert_container_running('CTIPV6')
    assert_equal(container['NetworkSettings']['Networks']['CTIP6NET']['GlobalIPv6Address'],
                 'fd00:198:18:230::10')
    link = json.loads(cmd(['ip', '-j', 'link', 'show', 'dev', 'pd-CTIPV6-0']))[0]
    assert_equal(link['master'], 'pd-CTIP6NET')


def test_dual_stack_attachment():
    """One attachment supports one explicit address from each configured family."""
    attachment = assert_container_running('CTDUAL')['NetworkSettings']['Networks']['CTDUALNET']
    assert_equal(attachment['IPAddress'], '198.18.233.10')
    assert_equal(attachment['GlobalIPv6Address'], 'fd00:198:18:233::10')


def test_default_network_isolation():
    """Omitting attachments uses network=none rather than an implicit Podman bridge."""
    container = assert_container_running('CTNONE')
    assert_equal(container['HostConfig']['NetworkMode'], 'none')
    assert_equal(container['HostConfig']['Privileged'], False)


def test_resource_overrides_and_removal(config):
    """Resource edits recreate the workload; removing overrides restores bounded defaults."""
    container = assert_container_running('CTRES')
    assert_equal(container['HostConfig']['Memory'], 128 * 1024**2)
    assert_equal(container['HostConfig']['PidsLimit'], 64)
    assert_equal(container['HostConfig']['CpuQuota'] / container['HostConfig']['CpuPeriod'], 0.5)
    original_id = container['Id']

    config.delete('delete container name CTRES memory')
    config.delete('delete container name CTRES cpus')
    config.delete('delete container name CTRES process-limit')
    config.commit()

    container = assert_container_running('CTRES')
    assert_not_equal(container['Id'], original_id)
    assert_equal(container['HostConfig']['Memory'], 512 * 1024**2)
    assert_equal(container['HostConfig']['PidsLimit'], 256)
    assert_equal(container['HostConfig']['CpuQuota'] / container['HostConfig']['CpuPeriod'], 1)


def test_published_tcp_port(container_scenario):
    """A TCP publication retains its explicit loopback host binding and destination port."""
    bindings = assert_container_running('CTPTCP')['HostConfig']['PortBindings']
    assert_equal(bindings['8080/tcp'], [{'HostIp': '127.0.0.1', 'HostPort': container_scenario['tcp_port']}])


def test_published_udp_port(container_scenario):
    """UDP publications preserve the selected protocol rather than defaulting to TCP."""
    bindings = assert_container_running('CTPUDP')['HostConfig']['PortBindings']
    assert_equal(bindings['5353/udp'], [{'HostIp': '127.0.0.1', 'HostPort': container_scenario['udp_port']}])


@pytest.mark.parametrize(('name', 'address'), [('CTIPV6', '2001:db8:ce::1'), ('P6FIRST', '2001:db8:ce::2')])
@pytest.mark.parametrize(('kind', 'port', 'target'), [(socket.SOCK_STREAM, 'tcp_port', 8080),
                                                     (socket.SOCK_DGRAM, 'udp_port', 5353)])
def test_ipv6_port_round_trip(container_scenario, name, address, kind, port, target):
    """Reach the member through its published router address and receive its reply."""
    with container_socket(name, socket.AF_INET6, kind) as service, namespace_socket(
            container_scenario['client_namespace'], socket.AF_INET6, kind) as client:
        service.bind(('::', target))
        if kind == socket.SOCK_STREAM:
            service.listen(1)
        client.connect((address, int(container_scenario[port])))
        client.sendall(b'query')
        if kind == socket.SOCK_STREAM:
            connection, _ = service.accept()
            with connection:
                connection.settimeout(3)
                assert connection.recv(5, socket.MSG_WAITALL) == b'query'
                connection.sendall(b'reply')
            assert client.recv(5, socket.MSG_WAITALL) == b'reply'
        else:
            message, peer = service.recvfrom(64)
            assert message == b'query'
            service.sendto(b'reply', peer)
            assert client.recv(64) == b'reply'
