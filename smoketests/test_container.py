"""CLI translation into native Podman networking and container configuration.

Common container-option cases share a bridge definition; network/VRF mutation cases
use separate objects. Idle workloads handle TERM so cleanup tests no stop timeout.
Traffic forwarding, DNS resolution, and application behavior live in functionaltests.
"""

import json
from pathlib import Path
import shlex
import socket
import tomllib

import pytest

if __name__ == '__main__':
    import sys
    raise SystemExit(pytest.main([__file__, '-v', '-s', *sys.argv[1:]]))

from nvyr.helpers.container_config import network_unit_name
from nvyr.helpers.process import cmd, rc_cmd
from smoketests.assertions import (
    assert_bridge_vlans, assert_config_commit_rejected, assert_config_names_unused, assert_container_running, assert_equal, assert_not_in,
)
from smoketests.support import configuration_case, wait_for
from smoketests.container_support import container_environment, container_suite, idle_container, image, ipv4_network, quadlet, volume_directory


def podman_arguments(settings):
    return [arg for directive in settings['PodmanArgs'] for arg in shlex.split(directive)]


def inspect_smoke_network():
    _, output = wait_for(lambda: rc_cmd(['podman', 'network', 'inspect', 'NVYRSMOKE']),
                         lambda result: result[0] == 0, description='NVYRSMOKE network created')
    return json.loads(output)[0]


def test_ipv4_network(config):
    """Netavark receives the configured subnet, gateway, and DNS setting."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24 gateway 198.18.230.1')
    config.set('set container network NVYRSMOKE disable-dns')
    config.commit()
    network = inspect_smoke_network()
    assert_equal(network['subnets'][0]['subnet'], '198.18.230.0/24')
    assert_equal(network['dns_enabled'], False)
    assert_equal(network['network_interface'], 'pd-NVYRSMOKE')


def test_network_vrf_and_mtu(config):
    """The network definition specifies the requested VRF and MTU."""
    config.set('set vrf name NVYRSMOKE table 28405')
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container network NVYRSMOKE vrf NVYRSMOKE mtu 1400')
    config.set('set container network NVYRSMOKE disable-dns')
    config.commit()

    options = quadlet('network')['Options']
    assert 'vrf=NVYRSMOKE' in options
    assert 'mtu=1400' in options


def test_access_vlan_survives_rejected_bridge_edit(config, image, request):
    original = config.get_config()
    assert_config_names_unused(original, 'br971')
    assert not Path('/sys/class/net/br971').exists()
    with configuration_case(config, request, original):
        config.set('set interfaces bridge br971 vlan-filtering')
        config.set('set container network NVYRSMOKE2 driver host-bridge source-interface br971')
        config.set('set container network NVYRSMOKE2 driver host-bridge access-vlan 95')
        config.set('set container network NVYRSMOKE2 disable-dns')
        config.set('set container network NVYRSMOKE2 subnet 198.18.230.0/24')
        config.set(f'set container name NVYRSMOKE image {image}')
        idle_container(config)
        config.set('set container name NVYRSMOKE network NVYRSMOKE2 id 0')
        config.commit()

        port = 'pd-NVYRSMOKE-0'
        original_container = assert_container_running('NVYRSMOKE')['Id']
        assert_bridge_vlans(port, {95: (True, True)})
        ifindex = Path('/sys/class/net', port, 'ifindex')
        original_index = ifindex.read_text()

        config.delete('delete interfaces bridge br971 vlan-filtering')
        assert_config_commit_rejected(config, 'access-vlan requires vlan-filtering on br971')
        assert_equal(assert_container_running('NVYRSMOKE')['Id'], original_container)
        assert_bridge_vlans(port, {95: (True, True)})
        assert_equal(ifindex.read_text(), original_index, msg='Rejected bridge edit recreated the workload port')

        config.delete('delete container network NVYRSMOKE2 driver host-bridge access-vlan')
        config.commit()
        assert_equal(Path('/sys/class/net/br971/bridge/vlan_filtering').read_text().strip(), '0')
        assert_container_running('NVYRSMOKE')


def test_container_capability(config, image):
    """The requested capability reaches the native Podman configuration."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE capability net-admin')
    config.commit()

    assert quadlet()['AddCapability'] == ['NET_ADMIN']


def test_container_capability_none(config, image):
    """Dropping defaults leaves no capabilities in the native Podman configuration."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE capability none')
    config.commit()

    settings = quadlet()
    assert settings['DropCapability'] == ['all']
    assert 'AddCapability' not in settings


def test_no_new_privileges(config, image):
    """The opt-in security option reaches Podman and is removed when deleted."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE no-new-privileges')
    config.commit()

    assert quadlet()['NoNewPrivileges'] == ['true']

    config.delete('delete container name NVYRSMOKE no-new-privileges')
    config.commit()

    assert 'NoNewPrivileges' not in quadlet()


def test_container_capability_none_with_explicit_addition(config, image):
    """Named capabilities are added after defaults are dropped; deleting none restores defaults."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE capability net-admin')
    config.commit()

    original = quadlet()
    assert 'DropCapability' not in original
    assert original['AddCapability'] == ['NET_ADMIN']

    config.set('set container name NVYRSMOKE capability none')
    config.commit()

    settings = quadlet()
    assert settings['DropCapability'] == ['all']
    assert settings['AddCapability'] == ['NET_ADMIN']

    config.delete('delete container name NVYRSMOKE capability none')
    config.commit()

    assert quadlet() == original


def test_container_uid_gid_and_restore_image_identity(config, image):
    """Explicit IDs reach Podman; auto restores the image's configured user."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE uid 1234 gid 5678')
    config.commit()

    settings = quadlet()
    assert settings['User'] == ['1234']
    assert settings['Group'] == ['5678']

    config.set('set container name NVYRSMOKE uid auto gid auto')
    config.commit()

    settings = quadlet()
    assert 'User' not in settings
    assert 'Group' not in settings


def test_container_gid_preserves_image_user(config, image):
    """A group-only override retains the user selected by the image."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE gid 5678')
    config.commit()

    settings = quadlet()
    image_config = json.loads(cmd(['podman', 'image', 'inspect', image]))[0]['Config']
    image_user = image_config.get('User', '').split(':', 1)[0] or '0'
    assert json.loads(settings['User'][0]) == image_user
    assert settings['Group'] == ['5678']


def test_container_name_servers(config, image, ipv4_network):
    """Explicit container DNS servers reach Podman independently of network DNS defaults."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRBASE')
    config.set('set container name NVYRSMOKE name-server 1.1.1.1')
    config.set('set container name NVYRSMOKE name-server 9.9.9.9')
    config.commit()

    assert quadlet()['DNS'] == ['1.1.1.1', '9.9.9.9']


def test_container_disable_dns(config, image, ipv4_network):
    """The container option leaves image resolver configuration untouched."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE disable-dns network NVYRBASE')
    config.commit()

    assert quadlet()['DNS'] == ['none']


def test_container_dns_conflict(config):
    """Keeping image resolv.conf and assigning servers are mutually exclusive."""
    config.set('set container name NVYRSMOKE image alpine disable-dns name-server 1.1.1.1')
    assert_config_commit_rejected(config, 'disable-dns conflicts with name-server')


def test_container_privileged(config, image):
    """Privileged mode is an explicit option rather than a default."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE privileged')
    config.commit()

    assert '--privileged' in podman_arguments(quadlet())


def test_container_entrypoint(config, image):
    """Entrypoint selects the executable independently of its arguments."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config, entrypoint=True)
    config.commit()

    assert json.loads(quadlet()['Entrypoint'][0]) == ['sh']


def test_network_unknown_vrf_rejected(config):
    """A dependency reference must resolve before Netavark receives it."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container network NVYRSMOKE vrf NVYRSMOKE')
    config.set('set container network NVYRSMOKE disable-dns')
    assert_config_commit_rejected(config, 'VRF NVYRSMOKE is not configured')


def test_network_vrf_dns_rejected(config):
    """VRF bridges must explicitly disable Aardvark until its VRF binding is supported."""
    config.set('set vrf name NVYRSMOKE table 28405')
    config.commit()

    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container network NVYRSMOKE vrf NVYRSMOKE')
    assert_config_commit_rejected(config, 'VRF networks require disable-dns')


def test_network_ipv6_mtu_rejected(config):
    """IPv6 networks cannot use an MTU below the protocol minimum."""
    config.set('set container network NVYRSMOKE subnet fd00:198:18:230::/64')
    config.set('set container network NVYRSMOKE mtu 1200')
    assert_config_commit_rejected(config, 'IPv6 networks require an mtu of at least 1280')


def test_container_mount_overlap_rejected(config):
    """A tmpfs must not hide a persistent mount or one of its subdirectories."""
    config.set('set container name NVYRSMOKE image alpine')
    config.set('set container name NVYRSMOKE volume DATA source NVYRSMOKE/data')
    config.set('set container name NVYRSMOKE volume DATA destination /data')
    config.set('set container name NVYRSMOKE tmpfs /data/cache size 1m')
    assert_config_commit_rejected(config, 'destinations must not overlap')


def test_volume_sources_and_ownership(config, image, volume_directory):
    """Host file mounts and image-resolved volume metadata reach Podman."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set(f'set container name NVYRSMOKE volume DATA source {volume_directory}')
    config.set('set container name NVYRSMOKE volume DATA destination /data')
    config.set('set container name NVYRSMOKE volume DATA owner user root group 0 recursive')
    config.set('set container name NVYRSMOKE volume DATA mode 0750')

    config.set('set container name NVYRSMOKE volume HOSTS source /etc/hosts')
    config.set('set container name NVYRSMOKE volume HOSTS destination /etc/hosts')
    config.set('set container name NVYRSMOKE volume HOSTS read-only')
    config.commit()

    volumes = quadlet()['Volume']
    assert '/etc/hosts:/etc/hosts:ro' in volumes
    assert f'{volume_directory}:/data:rw' in volumes
    assert volume_directory.stat().st_uid == 0
    assert volume_directory.stat().st_gid == 0
    assert volume_directory.stat().st_mode & 0o777 == 0o750


def test_ipv6_network(config):
    """An IPv6-only internal network retains its explicitly selected gateway."""
    config.set('set container network NVYRSMOKE subnet fd00:198:18:230::/64 gateway fd00:198:18:230::1')
    config.set('set container network NVYRSMOKE internal')
    config.commit()
    network = inspect_smoke_network()
    assert_equal(network['ipv6_enabled'], True)
    assert_equal(network['internal'], True)
    assert_equal(network['subnets'][0]['gateway'], 'fd00:198:18:230::1')


def test_network_isolation_disable_and_restore(config):
    """Commit replaces the bridge policy when isolation is disabled or restored."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.commit()
    network = inspect_smoke_network()
    assert_not_in('isolate', network.get('options', {}))

    config.set('set container network NVYRSMOKE isolation disable')
    config.commit()
    network = inspect_smoke_network()
    assert_equal(network['options']['isolate'], 'false')

    config.delete('delete container network NVYRSMOKE isolation disable')
    config.commit()
    network = inspect_smoke_network()
    assert_not_in('isolate', network.get('options', {}))


def test_network_attachment_and_defaults(config, image):
    """Quadlet specifies the static address and bounded memory/process defaults."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRSMOKE address 198.18.230.10')
    config.commit()

    settings = quadlet()
    assert settings['PidsLimit'] == ['256']
    assert {'--interactive=true', '--tty=true'} <= set(podman_arguments(settings))
    assert {'--memory=536870912', '--memory-swap=536870912', '--cpus=1'} <= set(podman_arguments(settings))
    network = network_unit_name('NVYRSMOKE')
    assert settings['Network'] == [f'{network}.network:host_interface_name=pd-NVYRSMOKE-0,ip=198.18.230.10']


def test_network_attachment_ids(config, image):
    """Explicit IDs select host veth names and survive removal of another attachment."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container network NVYRSMOKE2 subnet 198.18.231.0/24')
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRSMOKE')
    config.set('set container name NVYRSMOKE network NVYRSMOKE2 id 9')
    config.commit()

    first = network_unit_name('NVYRSMOKE') + '.network:host_interface_name=pd-NVYRSMOKE-0'
    second = network_unit_name('NVYRSMOKE2') + '.network:host_interface_name=pd-NVYRSMOKE-9'
    assert set(quadlet()['Network']) == {first, second}

    config.delete('delete container name NVYRSMOKE network NVYRSMOKE')
    config.commit()

    assert quadlet()['Network'] == [second]


def test_duplicate_attachment_ids_rejected(config):
    """Two implicit zero IDs fail verification before any image or workload is required."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container network NVYRSMOKE2 subnet 198.18.231.0/24')
    config.set('set container name NVYRSMOKE image alpine')
    config.set('set container name NVYRSMOKE network NVYRSMOKE')
    config.set('set container name NVYRSMOKE network NVYRSMOKE2')
    assert_config_commit_rejected(config, 'duplicate id 0')


def test_interactive_disable_and_restore(config, image):
    """Closing stdin preserves the terminal; deleting the override reopens stdin."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE interactive disable')
    config.commit()

    assert {'--interactive=false', '--tty=true'} <= set(podman_arguments(quadlet()))

    config.delete('delete container name NVYRSMOKE interactive disable')
    config.commit()

    assert {'--interactive=true', '--tty=true'} <= set(podman_arguments(quadlet()))


def test_tty_disable_and_restore(config, image):
    """Removing the terminal preserves open stdin; deleting the override restores the terminal."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE tty disable')
    config.commit()

    assert {'--interactive=true', '--tty=false'} <= set(podman_arguments(quadlet()))

    config.delete('delete container name NVYRSMOKE tty disable')
    config.commit()

    assert {'--interactive=true', '--tty=true'} <= set(podman_arguments(quadlet()))


def test_host_networking(config, image):
    """Host networking is passed explicitly to Podman."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE allow-host-networking')
    config.commit()

    assert quadlet()['Network'] == ['host']


def test_host_network_conflict_rejected(config):
    """Host networking and bridge attachments cannot describe the same container."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container name NVYRSMOKE image docker.io/library/busybox:1.37')
    config.set('set container name NVYRSMOKE allow-host-networking network NVYRSMOKE')
    assert_config_commit_rejected(config, 'allow-host-networking conflicts')


def test_incomplete_volume_rejected(config):
    """A source without a destination fails verification before native apply."""
    config.set('set container name NVYRSMOKE image docker.io/library/busybox:1.37')
    config.set('set container name NVYRSMOKE volume DATA source NVYRSMOKE/data')
    assert_config_commit_rejected(config, 'requires destination')


def test_ipv6_static_attachment(config, image):
    """An IPv6 attachment receives its configured address and named host veth."""
    config.set('set container network NVYRSMOKE subnet fd00:198:18:230::/64')
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRSMOKE address fd00:198:18:230::10')
    config.commit()

    network = network_unit_name('NVYRSMOKE')
    assert quadlet()['Network'] == [f'{network}.network:host_interface_name=pd-NVYRSMOKE-0,ip6=fd00:198:18:230::10']


def test_dual_stack_attachment(config, image):
    """One attachment supports one explicit address from each configured family."""
    config.set('set container network NVYRSMOKE subnet 198.18.230.0/24')
    config.set('set container network NVYRSMOKE subnet fd00:198:18:230::/64')
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRSMOKE address 198.18.230.10')
    config.set('set container name NVYRSMOKE network NVYRSMOKE address fd00:198:18:230::10')
    config.commit()

    network = network_unit_name('NVYRSMOKE')
    reference, options = quadlet()['Network'][0].split(':', 1)
    assert reference == f'{network}.network'
    assert set(options.split(',')) == {'host_interface_name=pd-NVYRSMOKE-0', 'ip=198.18.230.10', 'ip6=fd00:198:18:230::10'}


def test_default_network_isolation(config, image):
    """Omitting attachments uses network=none rather than an implicit Podman bridge."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.commit()

    settings = quadlet()
    assert settings['Network'] == ['none']
    assert '--privileged' not in podman_arguments(settings)


def test_resource_overrides_and_removal(config, image):
    """Resource overrides and their removal produce the requested Quadlet limits."""
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE memory 128m cpus 0.5 process-limit 64')
    config.commit()

    settings = quadlet()
    assert settings['PidsLimit'] == ['64']
    assert {'--memory=134217728', '--memory-swap=134217728', '--cpus=0.5'} <= set(podman_arguments(settings))

    config.delete('delete container name NVYRSMOKE memory')
    config.delete('delete container name NVYRSMOKE cpus')
    config.delete('delete container name NVYRSMOKE process-limit')
    config.commit()

    settings = quadlet()
    assert settings['PidsLimit'] == ['256']
    assert {'--memory=536870912', '--memory-swap=536870912', '--cpus=1'} <= set(podman_arguments(settings))


def test_registry_priority_order(config):
    """Search order follows numeric priorities without pulling an image."""
    if config.get_config().get('container', {}).get('registry'):
        config.delete('delete container registry')
    config.set('set container registry docker.io priority 20')
    config.set('set container registry quay.io priority 10')
    config.commit()

    settings = tomllib.loads(Path('/etc/containers/registries.conf.d/90-nvyr.conf').read_text())
    assert_equal(settings['unqualified-search-registries'], ['quay.io', 'docker.io'])


def test_published_tcp_port(config, image, ipv4_network):
    """A TCP publication retains its explicit loopback host binding and destination port."""
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRBASE')
    config.set('set container name NVYRSMOKE port WEB protocol tcp')
    config.set('set container name NVYRSMOKE port WEB source-address 127.0.0.1')
    config.set(f'set container name NVYRSMOKE port WEB source-port {port}')
    config.set('set container name NVYRSMOKE port WEB destination-port 8080')
    config.commit()

    assert quadlet()['PublishPort'] == [f'127.0.0.1:{port}:8080/tcp']


def test_published_udp_port(config, image, ipv4_network):
    """UDP publications preserve the selected protocol rather than defaulting to TCP."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    config.set(f'set container name NVYRSMOKE image {image}')
    idle_container(config)
    config.set('set container name NVYRSMOKE network NVYRBASE')
    config.set('set container name NVYRSMOKE port DNS protocol udp')
    config.set('set container name NVYRSMOKE port DNS source-address 127.0.0.1')
    config.set(f'set container name NVYRSMOKE port DNS source-port {port}')
    config.set('set container name NVYRSMOKE port DNS destination-port 5353')
    config.commit()

    assert quadlet()['PublishPort'] == [f'127.0.0.1:{port}:5353/udp']
