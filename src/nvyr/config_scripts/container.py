"""Validate, generate and apply container configuration.

Quadlet and systemd own the native object lifecycle. Generation prepares changed
definitions and snapshots installed files; one host call applies that result.
"""

from copy import deepcopy
from graphlib import CycleError, TopologicalSorter
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import tempfile

from nvyr.errors import RecoveryError, RouterError, ValidationError, Warning
from nvyr.render import json_text
from nvyr.tree import lookup
from nvyr.helpers import container_accounts as scopes, container_config as config, containers as worker, filesystem
from nvyr.helpers.process import CommandError
from nvyr.helpers.container_accounts import cmd, rc_cmd
from nvyr.helpers.template import render, write
from nvyr.helpers.verification import require_fields


RUNTIME = Path('/run/nvyr-containers')
STATE = Path('/config/podman/managed.json')
QUADLETS = Path('/run/containers/systemd')
REGISTRIES = Path('/etc/containers/registries.conf.d/90-nvyr.conf')
GENERATOR = '/usr/lib/systemd/system-generators/podman-system-generator'


def state_path():
    owner = scopes.current.get()
    return STATE.with_name(f'managed-{owner.name}.json') if owner else STATE


def unit_directory():
    owner = scopes.current.get()
    return owner.quadlets if owner else QUADLETS


def read_state():
    """Read native inventory; configd remains the sole owner of configuration."""
    if not state_path().exists():
        return {'objects': {}, 'interfaces': {}, 'inputs': {}}
    return json.loads(state_path().read_text())


def inventory(configuration):
    """Retain only the names needed to recognize and clean up native objects."""
    return {'objects': {kind: sorted(lookup(configuration, (kind,), {})) for kind in ('network', 'pod', 'name')},
            'interfaces': config.interface_owners(configuration)}


def get_config(context):
    """Collect intended settings, prior settings and affected native objects."""
    desired = lookup(context.effective, ('container',), {})
    previous = dict(lookup(context.previous_effective, ('container',), {}))
    return gather(context, desired, previous)


def gather(context, desired, previous):
    if context.recovery:
        # Include objects created before interrupted publication, even on deletion.
        applied = read_state()
        pending = state_path().with_suffix('.pending.json')
        interrupted = json.loads(pending.read_text()) if pending.exists() else {}
        for kind in ('network', 'pod', 'name'):
            names = set(applied['objects'].get(kind, ())) | set(interrupted.get('objects', {}).get(kind, ()))
            previous[kind] = {**dict.fromkeys(names, {}), **lookup(previous, (kind,), {})}

    changed = {}
    for kind in ('network', 'pod', 'name'):
        names = lookup(previous, (kind,), {}).keys() | lookup(desired, (kind,), {}).keys()
        affected = set(names) if context.recovery else set()
        for path in context.get_changed(('container', kind)):
            affected.update(names if len(path) <= 2 else names.intersection((path[2],)))
        changed[kind] = affected

    for kind, affected in changed.items():
        before = previous.get(kind, {})
        after = desired.get(kind, {})
        affected.update(before.keys() ^ after.keys())

    # Replacing a network affects its consumers; replacing a pod affects its members.
    for tree in (previous, desired):
        for name, section in lookup(tree, ('pod',), {}).items():
            if changed['network'].intersection(lookup(section, ('network',), {})):
                changed['pod'].add(name)
    for tree in (previous, desired):
        for name, section in lookup(tree, ('name',), {}).items():
            if (changed['network'].intersection(lookup(section, ('network',), {}))
                    or lookup(section, ('pod',), None) in changed['pod']):
                changed['name'].add(name)

    return {'container': desired, 'previous': previous,
            'accounts': lookup(context.effective, ('system', 'service-account'), {}),
            'bridges': lookup(context.effective, ('interfaces', 'bridge'), {}),
            'macvlans': lookup(context.effective, ('interfaces', 'macvlan'), {}),
            'changed': {kind: sorted(names) for kind, names in changed.items()},
            'vrfs': list(lookup(context.effective, ('vrf', 'name'), {}))}


def generate_missing(explicit, owner, state_directory):
    configuration = lookup(explicit, ('container',), {})
    networks = configuration.get('network', {})
    for kind in ('pod', 'name'):
        for name, workload in configuration.get(kind, {}).items():
            for network, attachment in workload.get('network', {}).items():
                driver = lookup(networks, (network, 'driver', 'macvlan'), None)
                if 'mac-address' in attachment or driver is None or driver.get('mode') == 'passthru':
                    continue
                address = bytearray(secrets.token_bytes(6))
                address[0] = (address[0] & 0xfc) | 0x02
                yield ('container', kind, name, 'network', network, 'mac-address'), address.hex(':')


def verify_registries(configuration):
    registries = lookup(configuration, ('registry',), {})
    priorities = set()
    for name, settings in registries.items():
        require_fields(settings, ('priority',), f'container registry {name}')
        priority = str(settings['priority'])
        # Equal priorities would leave registry precedence ambiguous.
        if int(priority) in priorities:
            raise ValidationError('container registry priorities must be unique')
        priorities.add(int(priority))


def verify_options(container, path):
    # Keeping the image resolver file conflicts with generating explicit server entries.
    if 'disable-dns' in container and lookup(container, ('name-server',), None):
        raise ValidationError(f'{path}: disable-dns conflicts with name-server')
    # Podman rejects --dns, including none, when the container has network=none.
    if (lookup(container, ('name-server',), None) or 'disable-dns' in container) and not (
            lookup(container, ('network',), None) or 'allow-host-networking' in container):
        raise ValidationError(f'{path}: DNS options require a network attachment or allow-host-networking')

    destinations = []
    for source, settings in lookup(container, ('device',), {}).items():
        destination = lookup(settings, ('destination',), source)
        destinations.append(PurePosixPath(destination))

    for destination in lookup(container, ('tmpfs',), {}):
        destinations.append(PurePosixPath(destination))

    destinations.extend(PurePosixPath(settings['destination']) for settings in lookup(container, ('volume',), {}).values()
                        if 'destination' in settings)
    variables = set(container.get('environment', {}))
    for name, attachment in container.get('secret', {}).items():
        # Each reference supplies exactly one environment variable or one file.
        if len(attachment) != 1:
            raise ValidationError(f'{path} secret {name}: choose either env or mount')
        if 'env' in attachment:
            variable = attachment['env']
            # Environment variables must have a single configured source.
            if variable in variables:
                raise ValidationError(f'{path}: duplicate environment variable {variable}')
            variables.add(variable)
        else:
            destinations.append(PurePosixPath(attachment['mount'].get('target', '/run/secrets/' + name)))

    for index, destination in enumerate(destinations):
        # Mounts and devices must not shadow one another at duplicate or nested destinations.
        if any(destination == other or destination in other.parents or other in destination.parents
               for other in destinations[:index]):
            raise ValidationError(f'{path}: mount and device destinations must not overlap')


def verify_network_driver(network, path, bridges):
    drivers = network.get('driver', {})
    # Each Podman network uses exactly one driver.
    if len(drivers) > 1:
        raise ValidationError(f'{path}: select only one network driver')
    driver = config.network_driver(network)
    # Direct attachments require an explicit lower interface.
    if driver != 'bridge':
        require_fields(drivers[driver], ('source-interface',), f'{path} driver {driver}')
        # VRF membership and inter-bridge isolation configure a managed host bridge.
        if 'vrf' in network or 'isolation' in network:
            raise ValidationError(f'{path}: vrf and isolation require the bridge driver')
    if driver == 'host-bridge':
        options = drivers[driver]
        source = options['source-interface']
        # Unmanaged mode needs a configured Linux bridge as its attachment point.
        if source not in bridges:
            raise ValidationError(f'{path}: {source} must be a configured bridge')

    if network.get('ipam') == 'dhcp':
        # The DHCP proxy keys leases by MAC, which ipvlan endpoints share.
        if driver not in ('macvlan', 'host-bridge'):
            raise ValidationError(f'{path}: DHCP requires the macvlan or host-bridge driver')
        # The DHCP proxy installs the leased addresses and gateway itself.
        conflicts = {'subnet', 'route', 'default-route-distance', 'no-default-route', 'internal'} & network.keys()
        if conflicts:
            raise ValidationError(f'{path}: DHCP conflicts with {", ".join(sorted(conflicts))}')


def verify_parent_mode(claimed, parent, driver, mode, path):
    # A first attachment establishes the parent driver and mode.
    if parent not in claimed:
        claimed[parent] = (driver, mode)
        return

    previous_driver, previous_mode = claimed[parent]
    # Macvlan and ipvlan each require the parent's receive handler.
    if previous_driver != driver:
        raise ValidationError(f'{path}: macvlan and ipvlan cannot share parent {parent}')
    # The IPvlan mode belongs to the parent and applies to every sibling.
    if driver == 'ipvlan' and previous_mode != mode:
        raise ValidationError(f'{path}: ipvlan networks on {parent} must use the same mode')
    # Passthru dedicates the lower device to a single endpoint.
    if 'passthru' in (previous_mode, mode):
        raise ValidationError(f'{path}: passthru requires exclusive use of {parent}')


def verify(configuration, context):
    """Check relationships and constraints beyond individual schema values."""
    accounts = configuration.get('accounts', {})
    vrfs = configuration['vrfs']
    bridges = configuration['bridges']
    macvlans = configuration['macvlans']
    configuration = configuration['container']
    verify_registries(configuration)

    networks = lookup(configuration, ('network',), {})
    config.verify_host_bridge_access_vlans(networks, {name for name, bridge in bridges.items() if 'vlan-filtering' not in bridge})
    config.verify_ipvlan_parents(configuration, macvlans)
    claimed = {}
    for name, network in networks.items():
        path = f'container network {name}'
        owner = network.get('service-account')
        # A rootless network can only create devices inside its owner's namespace.
        if owner and owner not in accounts:
            raise ValidationError(f'{path}: unknown service account {owner}')
        if owner and (config.network_driver(network) != 'bridge' or 'vrf' in network):
            raise ValidationError(f'{path}: service accounts require a private managed bridge without a host VRF')
        verify_network_driver(network, path, bridges)
        # Dependencies guard deletion; new references must resolve before generation.
        if 'vrf' in network and network['vrf'] not in vrfs:
            raise ValidationError(f'{path}: VRF {network["vrf"]} is not configured')
        # Aardvark cannot bind a bridge address in a VRF; require explicit network DNS opt-out.
        if 'vrf' in network and 'disable-dns' not in network:
            raise ValidationError(f'{path}: VRF networks require disable-dns because Aardvark cannot bind VRF addresses')
        # The IPv6 minimum depends on the subnets; the schema checks the general MTU range.
        if 'mtu' in network and int(network['mtu']) < 1280 and any(
                ':' in prefix for prefix in lookup(network, ('subnet',), {})):
            raise ValidationError(f'{path}: IPv6 networks require an mtu of at least 1280')

        # Explicit subnets make the configured network reproducible across boots.
        if network.get('ipam') != 'dhcp' and not network.get('subnet'):
            raise ValidationError(f'{path}: requires at least one subnet')
        driver = config.network_driver(network)
        segment = lookup(network, ('driver', driver, 'source-interface'), None)
        if driver == 'host-bridge':
            segment = config.host_bridge_segment(network['driver'][driver], bridges)
        # Each direct parent or bridge VLAN is a distinct segment; managed bridges install host routes.
        claimed_subnets = claimed.setdefault((owner, segment), [])
        subnets = []
        for prefix, settings in network.get('subnet', {}).items():
            subnet = ipaddress.ip_network(prefix)
            # Overlaps on the same segment would let independent allocators assign the same addresses.
            for other, owner in claimed_subnets:
                if other.version == subnet.version and other.overlaps(subnet):
                    raise ValidationError(f'{path}: subnet {prefix} overlaps {owner} {other}')
            claimed_subnets.append((subnet, name))
            subnets.append(subnet)
            # The native gateway must be a usable member of its associated subnet.
            gateway = ipaddress.ip_address(lookup(settings, ('gateway',), str(subnet.network_address + 1)))
            if gateway not in subnet or gateway == subnet.network_address or (
                    subnet.version == 4 and gateway == subnet.broadcast_address):
                raise ValidationError(f'{path}: gateway {gateway} is not usable in {prefix}')

            if 'allocation-range' in settings:
                pool = settings['allocation-range']
                if '/' in pool:
                    block = ipaddress.ip_network(pool)
                    first, last = block.network_address, block.broadcast_address
                else:
                    first, last = map(ipaddress.ip_address, pool.split('-'))
                # Podman assigns each pool to one subnet; both endpoints must belong to it.
                if first not in subnet or last not in subnet:
                    raise ValidationError(f'{path} subnet {prefix}: allocation-range {pool} must be inside {prefix}')

        for prefix, settings in network.get('route', {}).items():
            route_path = f'{path} route {prefix}'
            # Netavark needs a gateway to install a unicast route.
            require_fields(settings, ('next-hop',), route_path)
            gateway = ipaddress.ip_address(settings['next-hop'])
            # Netavark uses the destination family when installing the gateway.
            if gateway.version != ipaddress.ip_network(prefix).version:
                raise ValidationError(f'{route_path}: next-hop {gateway} must match the destination address family')
            # Each workload must be able to reach the gateway through this attachment.
            if not any(gateway in subnet for subnet in subnets):
                raise ValidationError(f'{route_path}: next-hop {gateway} is outside the subnets on this network')

    addresses = set()
    mac_addresses = set()
    parent_modes = {}
    ports = []
    pods = lookup(configuration, ('pod',), {})
    containers = lookup(configuration, ('name',), {})
    ordering = TopologicalSorter()
    for name, section in containers.items():
        if 'network-container' in section:
            parent = section['network-container']
            # Only a configured container has a Quadlet that can supply its namespace.
            if parent not in containers:
                raise ValidationError(f'container name {name}: network-container {parent} is not configured')
            # Podman rejects dependencies across pod membership boundaries.
            if 'pod' in containers[parent]:
                raise ValidationError(f'container name {name}: {parent} belongs to a pod; '
                                      f'configure pod {containers[parent]["pod"]} to share its network')
            # Namespace ownership excludes separate attachments, resolver options and port mappings.
            conflicts = {'network', 'pod', 'port', 'allow-host-networking', 'name-server', 'disable-dns'} & section.keys()
            if conflicts:
                raise ValidationError(f'container name {name}: network-container conflicts with {", ".join(sorted(conflicts))}')
            ordering.add(name, parent)

        for target, relations in section.get('depends-on', {}).items():
            path = f'container name {name} depends-on {target}'
            # All dependency targets must resolve to managed units.
            if target not in containers or target == name:
                raise ValidationError(f'{path}: select another configured container')
            # A dependency entry needs at least one native relationship.
            if not relations:
                raise ValidationError(f'{path}: specify a dependency type')
            if 'start-after' in relations:
                ordering.add(name, target)
            if 'start-before' in relations:
                ordering.add(target, name)

    # Namespace providers also impose startup order. A pure requirement adds no ordering edge.
    try:
        ordering.prepare()
    except CycleError as error:
        raise ValidationError('Container startup ordering cycle: ' + ' -> '.join(error.args[1])) from None

    # Pods and containers share native names and the pc-<name>-<id> interface namespace.
    if pods.keys() & containers.keys():
        raise ValidationError('Pod and container names must be distinct: ' + ', '.join(sorted(pods.keys() & containers.keys())))
    # Quadlet reserves <pod>-infra for the native namespace-holding container.
    infra_conflicts = {name + '-infra' for name in pods} & (pods.keys() | containers.keys())
    if infra_conflicts:
        raise ValidationError('Names conflict with pod infrastructure containers: ' + ', '.join(sorted(infra_conflicts)))

    owners = [('pod', name, section) for name, section in pods.items()]
    owners.extend(('name', name, section) for name, section in containers.items())
    for kind, name, container in owners:
        path = f'container {kind} {name}'
        owner = config.service_owner(configuration, kind, name)
        # Each Podman store and systemd user manager has a separate set of objects.
        if owner and owner not in accounts:
            raise ValidationError(f'{path}: unknown service account {owner}')
        if 'pod' in container and 'service-account' in container:
            raise ValidationError(f'{path}: set service-account on the pod')
        targets = set(container.get('depends-on', {}))
        if 'network-container' in container:
            targets.add(container['network-container'])
        for target in targets:
            if config.service_owner(configuration, 'name', target) != owner:
                raise ValidationError(f'{path}: {target} must use the same Podman account')
        # Pod members inherit all network-namespace settings from a configured pod.
        if 'pod' in container:
            # Resolve new references before a service is generated.
            if container['pod'] not in pods:
                raise ValidationError(f'{path}: pod {container["pod"]} is not configured')
            # Native members cannot override the pod's shared network settings.
            conflicts = {'network', 'port', 'allow-host-networking', 'host-name', 'name-server', 'disable-dns'} & container.keys()
            if conflicts:
                raise ValidationError(f'{path}: pod membership conflicts with {", ".join(sorted(conflicts))}; configure these on the pod')
        verify_options(container, path)

        # Only workload containers require an image; pods provide shared namespaces.
        if kind == 'name':
            require_fields(container, ('image',), path)
        # Host-networked containers cannot also attach bridges or publish ports.
        if 'allow-host-networking' in container and (lookup(container, ('network',), None) or lookup(container, ('port',), None)):
            raise ValidationError(f'{path}: allow-host-networking conflicts with network and port')
        # Publishing requires a network namespace connected to a bridge.
        if lookup(container, ('port',), None) and not lookup(container, ('network',), None):
            raise ValidationError(f'{path}: port publishing requires a network attachment')

        for variable, settings in lookup(container, ('environment',), {}).items():
            require_fields(settings, ('value',), f'{path} environment {variable}')

        for volume, settings in lookup(container, ('volume',), {}).items():
            location = f'{path} volume {volume}'
            require_fields(settings, ('source', 'destination'), location)
            owner = lookup(settings, ('owner',), None)
            # An owner node (especially recursive) must specify what ownership to change.
            if owner is not None and not ('user' in owner or 'group' in owner):
                raise ValidationError(f'{location} owner: specify user or group')

        attachment_ids = {}
        interface_names = set()
        for network, settings in lookup(container, ('network',), {}).items():
            # A referenced network must exist to select its native attachment options.
            if network not in networks:
                raise ValidationError(f'{path}: network {network} is not configured')
            definition = networks[network]
            # A bridge owned by another Podman instance is outside this account's namespace.
            if definition.get('service-account') != owner:
                raise ValidationError(f'{path}: network {network} must use the same Podman account')
            driver_name = config.network_driver(definition)
            if driver_name in ('macvlan', 'ipvlan'):
                driver = definition['driver'][driver_name]
                parent = driver['source-interface']
                # Aardvark only registers aliases on managed bridges.
                if settings.get('alias'):
                    raise ValidationError(f'{path} network {network}: DNS aliases require a bridge network')
                # All IPvlan endpoints inherit the MAC of their parent.
                if driver_name == 'ipvlan' and 'mac-address' in settings:
                    raise ValidationError(f'{path} network {network}: ipvlan uses the parent MAC; remove mac-address')
                mode = driver.get('mode', 'l2' if driver_name == 'ipvlan' else 'bridge')
                # Linux assigns the parent's MAC to passthru endpoints even if Podman requests a different one.
                if mode == 'passthru' and 'mac-address' in settings:
                    raise ValidationError(f'{path} network {network}: passthru uses the parent MAC; remove mac-address')
                # Only enabled workloads create endpoints on the lower device.
                if 'disable' not in container:
                    verify_parent_mode(parent_modes, parent, driver_name, mode, path)
            else:
                if driver_name == 'host-bridge':
                    parent = config.host_bridge_segment(definition['driver'][driver_name], bridges)
                    # DHCP owns DNS on this attachment; Aardvark cannot register a leased IP.
                    if settings.get('alias') and (definition.get('ipam') == 'dhcp' or 'disable-dns' in definition):
                        raise ValidationError(f'{path} network {network}: DNS aliases require host-local IPAM and network DNS')
                else:
                    parent = config.bridge_name(network)
                identifier = str(lookup(settings, ('id',), '0'))
                # Defaults participate in uniqueness checks just like explicitly configured IDs.
                if identifier in attachment_ids:
                    other = attachment_ids[identifier]
                    raise ValidationError(f'{path}: networks {other} and {network} use duplicate id {identifier}; assign unique IDs from 0 to 9')
                attachment_ids[identifier] = network

            # Active endpoints on the same link need distinct Ethernet addresses.
            if 'mac-address' in settings and 'disable' not in container:
                key = (parent, settings['mac-address'].lower())
                if key in mac_addresses:
                    raise ValidationError(f'{path} network {network}: duplicate MAC address {key[1]} on {parent}')
                mac_addresses.add(key)

            if 'interface-name' in settings:
                requested = settings['interface-name']
                # Each attachment needs a distinct device name within the shared network namespace.
                if requested in interface_names:
                    raise ValidationError(f'{path} network {network}: duplicate interface-name {requested}')
                interface_names.add(requested)

            # DHCP selects the address, so a static assignment cannot take effect.
            if definition.get('ipam') == 'dhcp' and settings.get('address'):
                raise ValidationError(f'{path} network {network}: static addresses conflict with DHCP')
            subnets = definition.get('subnet', {})
            families = set()
            for value in lookup(settings, ('address',), ()):
                address = ipaddress.ip_address(value)
                matches = [(ipaddress.ip_network(prefix), data) for prefix, data in subnets.items()
                           if address in ipaddress.ip_network(prefix)]
                # Podman accepts at most one explicitly selected address per family on a network.
                if address.version in families:
                    raise ValidationError(f'{path}: network {network} accepts one static address per family')
                families.add(address.version)
                # Static addresses must be allocatable on this network, not its gateway or broadcast.
                if not matches:
                    raise ValidationError(f'{path}: address {value} is outside network {network}')
                subnet, data = matches[0]
                gateway = ipaddress.ip_address(lookup(data, ('gateway',), str(subnet.network_address + 1)))
                if address in (subnet.network_address, gateway) or (
                        address.version == 4 and address == subnet.broadcast_address):
                    raise ValidationError(f'{path}: address {value} is reserved on network {network}')
                # Duplicate active static assignments cannot coexist on the same bridge.
                if 'disable' not in container:
                    key = (network, address)
                    if key in addresses:
                        raise ValidationError(f'{path}: address {value} is already assigned on network {network}')
                    addresses.add(key)

        # Netavark publishes host ports through a bridge.
        if container.get('port') and all(config.network_driver(networks[n]) != 'bridge' for n in container.get('network', {})):
            raise ValidationError(f'{path}: port publishing requires a managed bridge network attachment')

        for port, settings in lookup(container, ('port',), {}).items():
            location = f'{path} port {port}'
            require_fields(settings, ('protocol', 'source-port', 'destination-port'), location)
            address = ipaddress.ip_address(lookup(settings, ('source-address',), '0.0.0.0'))
            # Reject competing active host sockets before interrupting any containers.
            if 'disable' in container:
                continue
            for other_address, protocol, number in ports:
                if protocol == settings['protocol'] and number == int(settings['source-port']) and (
                        address == other_address or address.is_unspecified or other_address.is_unspecified):
                    raise ValidationError(f'{location}: published host port conflicts with another container')
            ports.append((address, settings['protocol'], int(settings['source-port'])))


def registry_text(configuration):
    # Disable prompts so unattended pulls try the explicitly ordered search list.
    registries = lookup(configuration, ('registry',), {})
    ordered = sorted(registries, key=lambda name: int(registries[name]['priority'])) or ['docker.io']
    return ('unqualified-search-registries = ' + json.dumps(ordered)
            + '\nshort-name-mode = "disabled"\n')


def render_container(name, section, image, networks=None):
    image_user = None
    if lookup(section, ('uid',), 'auto') == 'auto' and lookup(section, ('gid',), 'auto') != 'auto':
        owner = scopes.current.get()
        if owner:
            output = worker.host_output(worker.worker_command('image-metadata', image, owner.name))
        else:
            output = cmd(['podman', 'image', 'inspect', image])
        metadata = json.loads(output)
        image_user = metadata[0].get('Config', {}).get('User', '')
    return render('containers/container.container.j2', {
        'name': name, 'configuration': section, 'image': image, 'image_user': image_user, 'networks': networks or {},
        'service_owner': scopes.current.get()})


def validate_units(prepared):
    """Check the exact generated bytes with Podman's native Quadlet generator."""
    if not any(prepared[key] for key in ('networks', 'pods', 'containers')):
        return
    with tempfile.TemporaryDirectory(dir=RUNTIME, prefix='check-') as folder:
        expected = []
        for name, text in prepared['networks'].items():
            unit = config.network_unit_name(name)
            write(Path(folder) / (unit + '.network'), text)
            expected.append(unit + '-network.service')
        for name, text in prepared['pods'].items():
            unit = config.pod_unit_name(name)
            write(Path(folder) / (unit + '.pod'), text)
            expected.append(unit + '.service')
        for name, settings in prepared['containers'].items():
            unit = config.unit_name(name)
            write(Path(folder) / (unit + '.container'), settings['text'])
            expected.append(unit + '.service')
        # Unchanged definitions remain available for native dependency resolution.
        output = cmd(['env', f'QUADLET_UNIT_DIRS={folder}:{unit_directory()}', GENERATOR, *(['--user'] if scopes.current.get() else []), '--dryrun'])
        for unit in expected:
            if unit not in output:
                raise RouterError(f'Podman could not generate {unit}: {output.strip()}')


def volume_mounts(name, section, image=None):
    mounts = []
    accounts = None
    for volume, settings in sorted(lookup(section, ('volume',), {}).items()):
        source = config.volume_source(settings['source'])
        mount = {'name': volume, 'source': str(source), 'create': source.is_relative_to(config.volume_source(''))}
        owner = lookup(settings, ('owner',), {})
        for kind, key in (('user', 'uid'), ('group', 'gid')):
            value = lookup(owner, (kind,), None)
            if value is None:
                continue
            if value.isascii() and value.isdigit():
                mount[key] = int(value)
            else:
                if accounts is None:
                    service = scopes.current.get()
                    arguments = worker.worker_command('accounts', image, *([service.name] if service else []))
                    accounts = json.loads(worker.host_output(arguments) if service else cmd(arguments))
                if value not in accounts[kind]:
                    raise RouterError(f'Container {name} volume {volume}: {kind} {value!r} does not exist in image {image}')
                mount[key] = accounts[kind][value]
        mount['recursive'] = 'recursive' in owner
        if 'mode' in settings:
            mount['mode'] = int(settings['mode'], 8)
        mounts.append(mount)
    return mounts


def installed_files(previous, changed, replacements):
    """Snapshot exact installed definitions for compensation, without re-rendering."""
    snapshot = {'registry': REGISTRIES.read_text() if REGISTRIES.exists() else registry_text(previous),
                'networks': {}, 'pods': {}, 'containers': {}}
    for kind, suffix, naming, destination in (
            ('network', '.network', config.network_unit_name, 'networks'),
            ('pod', '.pod', config.pod_unit_name, 'pods'),
            ('name', '.container', config.unit_name, 'containers')):
        for name in changed[kind]:
            path = unit_directory() / (naming(name) + suffix)
            if not path.exists():
                continue
            value = path.read_text()
            if kind == 'name':
                environment = Path(config.environment_path(name))
                section = lookup(previous, ('name', name), {})
                value = {'text': value,
                         'environment': environment.read_text() if environment.exists() else None,
                         'mounts': volume_mounts(name, section, section.get('image')) if name in replacements else []}
            snapshot[destination][name] = value
    return snapshot


def fingerprint(*values):
    """Compare captured inputs without keeping another copy of their contents."""
    return sha256(json_text(values).encode()).hexdigest()


def generate(configuration, context):
    previous = configuration.get('previous', {})
    desired = configuration['container']
    owners = {section['service-account'] for tree in (previous, desired)
              for kind in ('name', 'pod', 'network') for section in tree.get(kind, {}).values()
              if 'service-account' in section}
    if context.recovery:
        owners.update(path.name[8:].split('.')[0] for path in STATE.parent.glob('managed-*.json'))
    if not owners:
        return generate_owner(configuration, context)

    plans = []
    for name in (None, *sorted(owners)):
        if name and name not in configuration['accounts']:
            # The account lifecycle retires its user manager on deletion.
            continue
        owner = scopes.Owner(name, int(configuration['accounts'][name]['uid'])) if name else None
        with scopes.selected(owner):
            subset = gather(context, config.by_owner(desired, name), config.by_owner(previous, name))
            try:
                plan = generate_owner(subset, context)
            except (RouterError, OSError) as error:
                if not context.recovery:
                    raise
                context.report(Warning(f'Podman configuration for {name or "root"}: {error}'))
                continue
            if plan:
                plans.append({'account': name, 'plan': plan})
    return {'owners': plans, 'recovery': context.recovery}


def generate_owner(configuration, context):
    """Capture native inputs and prepare application and rollback before any changes."""
    recovery = context.recovery
    pending_path = state_path().with_suffix('.pending.json')
    # An unconfigured router needs neither Podman nor a host worker.
    if not configuration['container'] and not state_path().exists() and not pending_path.exists():
        return None

    previous = configuration['previous']
    changed = deepcopy(configuration['changed'])
    configuration = configuration['container']
    old = read_state()
    pending = pending_path.read_text() if pending_path.exists() else None
    if pending is not None and not recovery:
        raise RecoveryError('An interrupted container operation needs recovery. Restart configd before retrying.')

    environment = {}
    unavailable = set()
    inputs = {}
    affected = set(changed['name'])
    # A whole-tree replay refreshes all inputs; an ordinary edit only reads affected workloads.
    selected = None
    if not recovery and previous != configuration:
        selected = set(config.with_dependents(affected, previous, configuration))
    for name, section in lookup(configuration, ('name',), {}).items():
        if not config.enabled(section, configuration):
            continue
        if selected is not None and name not in selected:
            if name in old['inputs']:
                inputs[name] = old['inputs'][name]
            continue
        if 'environment-file' in section:
            try:
                contents = filesystem.read_text(config.volume_source(''), section['environment-file'])
                if '\x00' in contents:
                    raise RouterError('Environment file must not contain NUL bytes')
                environment[name] = contents
            except FileNotFoundError:
                path = config.volume_source(section['environment-file'])
                context.report(Warning(f'Container {name}: environment file {path} is missing. '
                                       'Restore the file and reapply the container configuration.'))
            except (OSError, UnicodeError, RouterError) as error:
                if not recovery:
                    raise
                unavailable.add(name)
                context.report(Warning(f'Container unavailable: {name}: {error}'))
                continue
        inputs[name] = {'environment': fingerprint(environment.get(name))}
        previous_input = old['inputs'].get(name, {})
        if previous_input.get('environment') != inputs[name]['environment']:
            affected.add(name)

    changed['name'] = config.with_dependents(affected, previous, configuration)
    forward = {'registry': registry_text(configuration), 'networks': {}, 'pods': {}, 'containers': {}}
    networks = configuration.get('network', {})
    for name in changed['network']:
        if name in lookup(configuration, ('network',), {}):
            forward['networks'][name] = render('containers/network.network.j2', {
                'name': name, 'configuration': configuration['network'][name], 'service_owner': scopes.current.get()})
    for name in changed['pod']:
        section = lookup(configuration, ('pod', name), None)
        if section is not None and 'disable' not in section:
            forward['pods'][name] = render('containers/pod.pod.j2', {
                'name': name, 'configuration': section, 'networks': networks, 'service_owner': scopes.current.get()})
    for name in changed['name']:
        if name in unavailable:
            continue
        section = lookup(configuration, ('name', name), None)
        if section is not None and config.enabled(section, configuration):
            try:
                image = section['image']
                forward['containers'][name] = {'text': render_container(name, section, image, networks),
                                              'environment': environment.get(name),
                                              'mounts': volume_mounts(name, section, image)}
                if section.get('secret'):
                    forward['containers'][name]['secrets'] = sorted(section['secret'])
            except RouterError as error:
                if not recovery:
                    raise
                unavailable.add(name)
                context.report(Warning(f'Container unavailable: {name}: {error}'))

    if unavailable:
        for name in config.with_dependents(unavailable, configuration):
            if forward['containers'].pop(name, None) is not None:
                context.report(Warning(f'Container unavailable: {name}: its network provider is unavailable'))

    record = inventory(configuration)
    record['inputs'] = inputs
    forward['inventory'] = json_text(record)
    if (not recovery and not any(changed.values()) and forward['inventory'] == json_text(old)
            and REGISTRIES.exists() and REGISTRIES.read_text() == forward['registry']):
        return None

    validate_units(forward)
    rollback = installed_files(previous, changed, forward['containers']) if not recovery else None
    if rollback is not None:
        rollback['inventory'] = json_text(old)

    # Configd owns the recovery target. Retain only native cleanup identities here.
    cleanup = inventory(previous)
    interrupted = json.loads(pending) if pending is not None else {}
    for kind in ('network', 'pod', 'name'):
        cleanup['objects'][kind] = sorted(set(cleanup['objects'][kind]) | set(record['objects'][kind]))
    cleanup['interfaces'] = {**old['interfaces'], **interrupted.get('interfaces', {}),
                             **cleanup['interfaces'], **record['interfaces']}

    return {'changed': changed, 'recovery': recovery, 'forward': forward, 'rollback': rollback,
            'expected': fingerprint(old, pending), 'cleanup': json_text(cleanup)}


def inspect_record(kind, name):
    try:
        data = json.loads(cmd(['podman', kind, 'inspect', name]))
    except CommandError:
        if rc_cmd(['podman', kind, 'exists', name])[0] == 1:
            return None
        raise
    return data[0] if isinstance(data, list) else data


def owned_record(kind, name):
    status, output = rc_cmd(['podman', kind, 'exists', name])
    if status == 1:
        return None
    if status:
        raise RouterError(output.strip() or f'Cannot inspect {kind} {name}')
    item = inspect_record(kind, name)
    if item is None:
        return None
    if kind == 'network':
        labels = item.get('labels', {})
    elif kind == 'pod':
        labels = item.get('Labels', {})
    else:
        labels = item.get('Config', {}).get('Labels', {})
    if (labels or {}).get('nvyr.managed') != 'true':
        raise RouterError(f'{kind} {name} exists outside nVyR management')
    return item


def owned(kind, name):
    return owned_record(kind, name) is not None


def validate_pod_members(name, members):
    pod = inspect_record('pod', name)
    if pod is None:
        return
    # An interrupted move can leave a known managed container in its former pod.
    for member in pod.get('Containers', []):
        if member['Id'] == pod.get('InfraContainerID'):
            continue
        if member['Name'] not in members:
            raise RouterError(f'Pod {name} contains unmanaged member {member["Name"]}')
        owned('container', member['Name'])


def validate_ownership(previous, desired, changed):
    """Reject foreign Podman objects and occupied host names before stopping workloads."""
    owned_objects = set()
    for section, kind in (('network', 'network'), ('name', 'container'), ('pod', 'pod')):
        for name in changed[section]:
            # Removing prefixes must never allow adoption or removal of manually created objects.
            if owned(kind, name):
                owned_objects.add((kind, name))

    # A native name may already belong to the other kind outside this configuration.
    for section, other_section, other_kind in (('pod', 'name', 'container'), ('name', 'pod', 'pod')):
        for name in set(changed[section]) & set(desired['objects'].get(section, ())):
            if owned(other_kind, name) and name not in previous['objects'].get(other_section, ()):
                raise RouterError(f'{other_kind} {name} already uses the requested name')

    # Removing a pod also removes its members; never delete a manually joined workload.
    for name in changed['pod']:
        if ('pod', name) not in owned_objects:
            continue
        members = set(previous['objects'].get('name', ())) | set(desired['objects'].get('name', ()))
        validate_pod_members(name, members)

    native_kinds = {'network': 'network', 'pod': 'pod', 'name': 'container'}
    affected = {(native_kinds[kind], name)
                for kind, names in changed.items() for name in names}
    desired_interfaces = {name: owner for name, owner in desired['interfaces'].items() if tuple(owner) in affected}
    # No host interfaces are needed when all bridge networks and attachments are removed.
    if not desired_interfaces:
        return

    previous_interfaces = previous['interfaces']
    links = json.loads(cmd(['ip', '-j', '-d', 'link', 'show']))
    for link in links:
        interface = link['ifname']
        # Existing interfaces outside the requested names are irrelevant to this transaction.
        if interface not in desired_interfaces:
            continue

        owner = tuple(previous_interfaces.get(interface, ()))
        # Only a previously managed and still owned object may retain or release this name.
        if owner not in owned_objects:
            raise RouterError(f'Container interface {interface} already exists outside nVyR container management')

        expected_kind = 'bridge' if owner[0] == 'network' else 'veth'
        # A different device kind indicates the name was reused outside Podman.
        if link.get('linkinfo', {}).get('info_kind') != expected_kind:
            raise RouterError(f'Container interface {interface} exists with an unexpected device type')


def configure_registry(text):
    REGISTRIES.parent.mkdir(parents=True, exist_ok=True)
    REGISTRIES.parent.chmod(0o755)
    write(REGISTRIES, text, mode=0o644)


def remove_remaining_containers(names):
    """After a lost Quadlet, only Podman knows which old namespace each workload uses."""
    records = [record for name in names if (record := owned_record('container', name)) is not None]
    identifiers = {record['Id'] for record in records}
    dependencies = TopologicalSorter()
    for record in records:
        parents = identifiers.intersection(record.get('Dependencies') or ())
        dependencies.add(record['Id'], *parents)
    for identifier in reversed(list(dependencies.static_order())):
        cmd(['podman', 'container', 'rm', '--ignore', '--force', identifier], timeout=45)


def remove_quadlets(changed, *, recovery=False):
    """Stop known units in systemd dependency order, then remove their definitions."""
    definitions = []
    units = []
    for kind, suffix, naming in (('name', '.container', config.unit_name),
                                 ('pod', '.pod', config.pod_unit_name),
                                 ('network', '.network', config.network_unit_name)):
        for name in changed[kind]:
            definitions.append(unit_directory() / (naming(name) + suffix))
            units.append(naming(name) + ('-network.service' if kind == 'network' else '.service'))

    if units:
        # Include exited network units and pending restarts, not just running processes.
        loaded = json.loads(cmd(['systemctl', 'list-units', '--all', '--output=json', *units]))
        # A dependency on a disabled container creates a not-found placeholder in systemd.
        stoppable = [unit['unit'] for unit in loaded if unit.get('load') != 'not-found']
        if stoppable:
            cmd(['systemctl', 'stop', *stoppable], timeout=180)
    for path in definitions:
        path.unlink(missing_ok=True)

    # Runtime Quadlets disappear across boot; remove any interrupted native objects.
    if recovery:
        remove_remaining_containers(changed['name'])
        for name in changed['pod']:
            if owned('pod', name):
                cmd(['podman', 'pod', 'rm', '--force', name], timeout=45)
    for name in changed['name']:
        Path(config.environment_path(name)).unlink(missing_ok=True)


def missing_bind_allowed(mount):
    return not mount['create'] and not any(key in mount for key in ('uid', 'gid', 'mode'))


def write_definition(path, text):
    owner = scopes.current.get()
    write(path, text)
    if owner:
        os.chown(path, 0, owner.uid)
        path.chmod(0o640)


def prepare(name, prepared, *, report=print):
    """Install a generated unit and its captured environment and prepare volume sources."""
    if prepared['environment'] is not None:
        path = Path(config.environment_path(name))
        filesystem.protected_directory(path.parent)
        write_definition(path, prepared['environment'])
    for mount in prepared['mounts']:
        owner = scopes.current.get()
        if owner and mount['create'] and not Path(mount['source']).exists():
            # Create relative volumes with the account's permissions, including intermediate directories.
            cmd(owner.command(['mkdir', '-p', '--', mount['source']]))
        try:
            descriptor = filesystem.open_source('/', mount['source'].lstrip('/'), create=mount['create'])
        except FileNotFoundError:
            if not missing_bind_allowed(mount):
                raise
            report(Warning(f'Container {name} volume {mount["name"]}: bind source {mount["source"]} is missing. '
                           f'Restore the source and run "restart container {name}".'))
            continue
        try:
            uid, gid = mount.get('uid', -1), mount.get('gid', -1)
            if owner:
                base = scopes.reserve_mapping(owner)
                uid = scopes.mapped_id(uid, owner, base)
                gid = scopes.mapped_id(gid, owner, base)
            filesystem.source_permissions(descriptor, uid=uid, gid=gid,
                                          mode=mount.get('mode'), recursive=mount['recursive'])
        finally:
            os.close(descriptor)
    write_definition(unit_directory() / (config.unit_name(name) + '.container'), prepared['text'])


def execute_change(prepared, changed, *, recovery=False, report=print, starts=None):
    """Install definitions and let systemd resolve their native dependencies."""
    configure_registry(prepared['registry'])
    remove_quadlets(changed, recovery=recovery)
    # Quadlet does not modify an existing network's parameters, or remove it by default.
    for name in changed['network']:
        if owned('network', name):
            cmd(['podman', 'network', 'rm', name])

    unit_directory().mkdir(parents=True, exist_ok=True, mode=0o700)
    units = []
    for name, text in prepared['networks'].items():
        unit = config.network_unit_name(name)
        write_definition(unit_directory() / (unit + '.network'), text)
        units.append(unit + '-network.service')
    for name, text in prepared['pods'].items():
        unit = config.pod_unit_name(name)
        write_definition(unit_directory() / (unit + '.pod'), text)
        units.append(unit + '.service')
    for name, settings in prepared['containers'].items():
        try:
            prepare(name, settings, report=report)
            units.append(config.unit_name(name) + '.service')
        except (OSError, RouterError) as error:
            if not recovery:
                raise
            report(Warning(f'Container unavailable: {name}: {error}'))
    cmd(['systemctl', 'daemon-reload'])

    if starts is not None:
        starts.append((scopes.current.get(), units))
    else:
        start_units(units)


def start_units(units):
    if units:
        # Queue one transaction so Before/After and Requisite see all start jobs.
        # Weak dependencies let systemd start independent units if a workload fails.
        cmd(['systemd-run', '--no-block', '--collect', '--property', 'Wants=' + ' '.join(units), '/usr/bin/true'])


def warn_missing_secrets(containers, report):
    if not any(settings.get('secrets') for settings in containers.values()):
        return

    try:
        names = set(cmd(['podman', 'secret', 'ls', '--format', '{{.Name}}']).splitlines())
    except CommandError as error:
        report(Warning(f'Could not check Podman secret availability: {error}'))
        return

    for name, settings in containers.items():
        for missing in sorted(set(settings.get('secrets', ())) - names):
            report(Warning(f'Container {name}: secret {missing} is missing. '
                           f'Create it and run "restart container {name}".'))


def check_mount_sources(prepared):
    """Check existing host sources before stopping any workload, in the host namespace."""
    for settings in prepared['containers'].values():
        for mount in settings['mounts']:
            try:
                descriptor = filesystem.open_source('/', mount['source'].lstrip('/'))
            except FileNotFoundError:
                if mount['create'] or missing_bind_allowed(mount):
                    continue
                raise RouterError(f'Container bind source does not exist: {mount["source"]}') from None
            os.close(descriptor)


def apply_account(item, report, starts=None):
    name = item['account']
    owner = scopes.identify(name) if name else None
    plan = item['plan']
    with scopes.selected(owner):
        if owner:
            configure_registry(plan['forward']['registry'])
            scopes.setup(owner)
        apply(plan, report=report, starts=starts)
    return owner, plan


def apply_accounts(generated, report):
    if generated['recovery']:
        for item in generated['owners']:
            try:
                apply_account(item, report)
            except (RouterError, OSError) as error:
                report(Warning(f'Podman recovery for {item["account"] or "root"}: {error}'))
        return

    starts = []
    completed = []
    try:
        for item in generated['owners']:
            completed.append(apply_account(item, report, starts))
        # Release the old manager's host ports before any new owner starts.
        for owner, units in starts:
            with scopes.selected(owner):
                start_units(units)
    except Exception:
        for owner, plan in reversed(completed):
            with scopes.selected(owner):
                execute_change(plan['rollback'], plan['changed'], report=report)
                write(state_path(), plan['rollback']['inventory'])
        raise


def apply(generated, context=None, *, report=print, starts=None):
    """Apply prepared files, or transport them to the host when called by configd.

    The worker calls this stage without a CommitContext, under its operation lock.
    Only execution crosses that boundary; generation always runs once in configd.
    """
    if generated is None:
        return
    if context is not None:
        return worker.run_apply(generated, recovery=context.recovery, report=context.report)

    if 'owners' in generated:
        return apply_accounts(generated, report)

    pending_path = state_path().with_suffix('.pending.json')
    pending = pending_path.read_text() if pending_path.exists() else None
    previous = read_state()
    # Another worker may have applied between generation and application.
    if fingerprint(previous, pending) != generated['expected']:
        raise RouterError('Container state changed after generation; retry the commit')
    if pending is not None:
        interrupted = json.loads(pending)
        previous['interfaces'].update(interrupted.get('interfaces', {}))
        for kind, names in interrupted.get('objects', {}).items():
            previous['objects'][kind] = sorted(set(previous['objects'].get(kind, ())) | set(names))
    validate_ownership(previous, json.loads(generated['forward']['inventory']), generated['changed'])
    warn_missing_secrets(generated['forward']['containers'], report)
    recovery = generated['recovery']
    if not recovery:
        check_mount_sources(generated['forward'])
    STATE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    write(pending_path, generated['cleanup'])

    try:
        execute_change(generated['forward'], generated['changed'], recovery=recovery, report=report, starts=starts)
        write(state_path(), generated['forward']['inventory'])
        pending_path.unlink()
    except Exception as error:
        if recovery:
            raise RouterError(f'Container recovery incomplete: {error}') from error
        try:
            execute_change(generated['rollback'], generated['changed'], report=report)
            write(state_path(), generated['rollback']['inventory'])
            pending_path.unlink(missing_ok=True)
        except Exception as rollback:
            raise RecoveryError(f'Container apply failed: {error}; rollback failed: {rollback}') from error
        raise RouterError(f'Container apply failed; previous configuration restored: {error}') from error
