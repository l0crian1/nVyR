"""Download DB-IP Country and ASN Lite and atomically refresh configured address groups.

The provider hash describes the uncompressed CSV. Downloaded generations are
immutable; active metadata for each dataset advances only after the kernel accepts it.
"""

import csv
from datetime import datetime, timezone
import gzip
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from urllib.error import URLError
from urllib.request import Request, urlopen
import zlib

from nvyr.helpers import service_firewall, service_vrf
from nvyr.errors import BusyError, OperationalError, RecoveryError, recovery_required
from nvyr.helpers import access, geoip_config, nftables, nftables_bridge
from nvyr.helpers.nftables_formatters import nft_singleton_name
from nvyr.storage import atomic_json, sync_directory
from nvyr.tree import lookup


PAGE = 'https://db-ip.com/db/download/ip-to-country-lite'
ASN_PAGE = 'https://db-ip.com/db/download/ip-to-asn-lite'
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_CSV = 128 * 1024 * 1024
MAX_ROWS = 2_000_000
ATTRIBUTION = 'IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0'


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


class DownloadPage(HTMLParser):
    """Read the CSV card's published checksum and link, never the MMDB card."""

    def __init__(self, dataset):
        super().__init__()
        self.download = re.compile(rf'https://download\.db-ip\.com/free/dbip-{dataset}-lite-(\d{{4}}-\d{{2}})\.csv\.gz')
        self.tag = None
        self.text = ''
        self.label = None
        self.fields = {}
        self.releases = []

    def handle_starttag(self, tag, attrs):
        if tag == 'dl':
            self.fields = {}
        if tag in ('dt', 'dd'):
            self.tag, self.text = tag, ''
        if tag == 'a':
            url = dict(attrs).get('href', '')
            match = self.download.fullmatch(url)
            checksum = self.fields.get('SHA1SUM', '')
            if match and self.fields.get('Format') == 'CSV' and re.fullmatch('[0-9a-f]{40}', checksum):
                self.releases.append({'release': match[1], 'sha1': checksum, 'url': url})

    def handle_data(self, data):
        if self.tag:
            self.text += data

    def handle_endtag(self, tag):
        if tag == self.tag:
            if tag == 'dt':
                self.label = self.text.strip()
            else:
                self.fields[self.label] = self.text.strip()
            self.tag = None


def fetch(url, destination, limit):
    """Bound both the request duration and accepted transfer size."""
    request = Request(url, headers={'User-Agent': 'nVyR-GeoIP/0.1'})
    deadline = time.monotonic() + 180
    with urlopen(request, timeout=30) as response:
        # Redirects must retain HTTPS and the expected provider host.
        if not response.url.startswith(('https://db-ip.com/', 'https://download.db-ip.com/')):
            raise OperationalError('DB-IP redirected to an unexpected download host')
        total = 0
        while block := response.read(64 * 1024):
            total += len(block)
            if total > limit or time.monotonic() > deadline:
                raise OperationalError('DB-IP download exceeds the supported size or duration')
            destination.write(block)


def read_rows(path, expected_hash, selections=None, *, dataset='country'):
    """Validate a compressed generation and collect integer intervals only for selected codes or ASNs."""
    selected = {} if selections is None else {key: [] for key in selections}
    by_selector = {}
    for key, values in (selections or {}).items():
        for value in values:
            by_selector.setdefault((key[0], value), []).append(key)

    digest = hashlib.sha1()
    length = count = 0
    families = set()
    with gzip.open(path, 'rb') as stream:
        while line := stream.readline(1025):
            length += len(line)
            count += 1
            if len(line) > 1024 or length > MAX_CSV or count > MAX_ROWS:
                raise OperationalError('DB-IP CSV exceeds the supported size')
            digest.update(line)
            row = next(csv.reader([line.decode('utf-8')], strict=True))
            if dataset == 'country':
                if len(row) != 3 or row[2] not in geoip_config.COUNTRIES:
                    raise OperationalError(f'Invalid DB-IP country CSV record {count}')
                selector = row[2]
            else:
                if len(row) != 4 or not re.fullmatch('[0-9]{1,10}', row[2]) or int(row[2]) > 0xffffffff:
                    raise OperationalError(f'Invalid DB-IP ASN CSV record {count}')
                selector = int(row[2])
            start, end = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
            if start.version != end.version or int(start) > int(end):
                raise OperationalError(f'Invalid DB-IP address range at record {count}')
            family = 'ipv' + str(start.version)
            families.add(family)
            for key in by_selector.get((family, selector), ()):
                selected[key].append((int(start), int(end)))

    if digest.hexdigest() != expected_hash:
        raise OperationalError('DB-IP CSV checksum mismatch')
    if families != {'ipv4', 'ipv6'}:
        raise OperationalError('DB-IP CSV must contain both IPv4 and IPv6 records')
    return selected


def elements(selections, members, table='nvyr_filter', *, table_family='inet'):
    """Keep flush and every insertion together in one nftables transaction."""
    lines = []
    for family, name in sorted(selections):
        native = nft_singleton_name('address-group', family, name)
        lines.append(f'flush set {table_family} {table} {native}')
        values = members[family, name]
        # Splitting the input lines does not split the kernel transaction.
        for offset in range(0, len(values), 1000):
            body = ', '.join(values[offset:offset + 1000])
            lines.append(f'add element {table_family} {table} {native} {{ {body} }}')
    return '\n'.join(lines) + '\n'


class Dataset:
    def __init__(self, name, directory):
        self.name = name
        self.page = PAGE if name == 'country' else ASN_PAGE
        self.directory = Path(directory)
        self.lock = threading.RLock()

    def metadata(self, name):
        path = self.directory / (name + '.json')
        if not path.exists():
            return None
        value = json.loads(path.read_text())
        if name in ('active', 'downloaded'):
            if not re.fullmatch('[0-9a-f]{40}', value.get('sha1', '')):
                raise OperationalError('Invalid GeoIP cache metadata')
        return value

    def database(self, metadata):
        return self.directory / (metadata['sha1'] + '.csv.gz')

    def record(self, name, value):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_json(self.directory / (name + '.json'), value, mode=0o600)

    def download(self, validate=read_rows):
        """Check release metadata; reuse a fully verified download on retries."""
        with self.lock:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                with tempfile.TemporaryFile() as page:
                    fetch(self.page, page, 1024 * 1024)
                    page.seek(0)
                    parser = DownloadPage(self.name)
                    parser.feed(page.read().decode('utf-8'))
                if len(parser.releases) != 1:
                    raise OperationalError('Cannot identify DB-IP CSV release/checksum; existing groups were retained')
                release = parser.releases[0]
                path = self.database(release)
                if not path.exists():
                    with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as stream:
                        temporary = Path(stream.name)
                        try:
                            fetch(release['url'], stream, MAX_DOWNLOAD)
                            stream.flush()
                            os.fsync(stream.fileno())
                            validate(temporary, release['sha1'], dataset=self.name)
                            os.replace(temporary, path)
                            sync_directory(self.directory)
                        finally:
                            temporary.unlink(missing_ok=True)
                self.record('downloaded', release)
                self.record('check', {'time': now(), 'error': None})
                return release
            except (OSError, EOFError, ValueError, csv.Error, zlib.error, URLError, OperationalError) as error:
                self.record('check', {'time': now(), 'error': str(error)})
                raise OperationalError(f'GeoIP update failed: {error}') from error

    def cached(self, *, recovery=False, report=print, validate=read_rows):
        metadata = self.metadata('active') or self.metadata('downloaded')
        if metadata is not None:
            return metadata

        if recovery:
            reason = f'GeoIP cache is missing for {self.name}'
        else:
            try:
                return self.download(validate)
            except OperationalError as error:
                reason = str(error)

        report(f'Warning: {reason}. {self.name} ranges will be empty until a successful update.\n')
        return None

    def publish(self, metadata):
        with recovery_required('GeoIP sets loaded but cache publication failed; restart configd to recover'):
            self.record('active', metadata | {'applied': now()})


def merged_ranges(intervals, family):
    """Union selected ranges before loading nft, including overlaps across datasets."""
    address = ipaddress.IPv4Address if family == 'ipv4' else ipaddress.IPv6Address
    intervals.sort()
    merged = []
    for low, high in intervals:
        if merged and low <= merged[-1][1] + 1:
            if high > merged[-1][1]:
                merged[-1] = (merged[-1][0], high)
        else:
            merged.append((low, high))
    return [str(address(low)) if low == high else f'{address(low)}-{address(high)}' for low, high in merged]


def group_feeds(groups, keys):
    return {name for key in keys for name in groups[key]}


def referenced_sets(groups, objects):
    return {key for key in groups if ('set', nft_singleton_name('address-group', *key)) in objects}


class Selection:
    """Use ranges collected during download validation for this commit or refresh."""

    def __init__(self, groups):
        self.groups = groups
        self.prepared = {}

    def validate(self, path, checksum, *, dataset):
        selectors = {key: feeds[dataset] for key, feeds in self.groups.items() if dataset in feeds}
        ranges = read_rows(path, checksum, selectors, dataset=dataset)
        self.prepared[dataset] = (checksum, selectors, ranges)

    def read(self, dataset, release, selectors):
        checksum = release['sha1']
        cached = self.prepared.get(dataset.name)
        # A commit may have edited selectors while the updater was downloading.
        if cached and cached[0] == checksum and all(cached[1].get(key) == values for key, values in selectors.items()):
            return {key: cached[2][key] for key in selectors}

        return read_rows(dataset.database(release), checksum, selectors, dataset=dataset.name)


class Manager:
    def __init__(self, directory='/config/geoip', *, namespace=None):
        self.namespace = namespace
        self.directory = Path(directory)
        self.datasets = {'country': Dataset('country', self.directory),
                         'asn': Dataset('asn', self.directory / 'asn')}
        self.lock = threading.RLock()
        self.update_lock = threading.Lock()

    def statements(self, groups, inet, bridge, releases, table, selection):
        keys = inet | bridge
        intervals = {key: [] for key in keys}
        for name in sorted(group_feeds(groups, keys)):
            release = releases.get(name)
            if release is None:
                continue
            selections = {key: groups[key][name] for key in keys if name in groups[key]}
            try:
                ranges = selection.read(self.datasets[name], release, selections)
            except (OSError, EOFError, ValueError, csv.Error, zlib.error) as error:
                raise OperationalError(f'Cannot read GeoIP cache for {name}: {error}') from error
            for key, values in ranges.items():
                intervals[key].extend(values)

        members = {key: merged_ranges(values, key[0]) for key, values in intervals.items()}
        return elements(inet, members, table) + elements(bridge, members, table, table_family='bridge')

    def apply(self, rendered, context, rebuild, *, configuration=None, table='nvyr_filter',
              owner='firewall', check_only=False, bridge_rebuild=()):
        configuration = context.effective if configuration is None else configuration
        groups = geoip_config.groups(configuration)
        inet = referenced_sets(groups, rebuild)
        bridge = referenced_sets(groups, bridge_rebuild)
        accounting = 'connection-accounting' in configuration.get('firewall', {}).get('global-options', {})

        with self.lock:
            releases = {}
            first = set()
            selection = Selection(groups)
            for name in sorted(group_feeds(groups, inet | bridge)):
                dataset = self.datasets[name]
                release = dataset.cached(recovery=context.recovery or check_only, report=context.report,
                                         validate=selection.validate)
                releases[name] = release
                if release and dataset.metadata('active') is None:
                    first.add(name)

            # A first usable feed also fills groups that were installed empty earlier.
            if first:
                affected = {key for key, feeds in groups.items() if first.intersection(feeds)}
                inet.update(affected)
                bridge.update(referenced_sets(affected, nftables_bridge.references(configuration)))
                for name in group_feeds(groups, affected) - releases.keys():
                    releases[name] = self.datasets[name].metadata('active')

            if inet or bridge:
                rendered += '\n' + self.statements(groups, inet, bridge, releases, table, selection)
            nftables.manager.apply(rendered, context.state_directory, accounting=None if self.namespace else accounting,
                                   owner=owner, check_only=check_only)
            if not check_only:
                for name in first:
                    self.datasets[name].publish(releases[name])

    def update(self, engine):
        access.require_role('net-admin')
        with self.update_lock:
            return self._update(engine)

    def _update(self, engine):
        with engine.mutex:
            self.ready(engine)
            groups = geoip_config.groups(service_firewall.policy(engine.running, self.namespace))
            if not groups:
                return {'text': 'No GeoIP address-groups configured.\n'}

        # Fetch outside the engine lock. Re-read the running selectors before installing.
        selection = Selection(groups)
        downloaded = {}
        warnings = []
        for name in sorted(group_feeds(groups, groups)):
            try:
                downloaded[name] = self.datasets[name].download(selection.validate)
            except OperationalError as error:
                warnings.append(f'Warning: {name}: {error}\n')

        with engine.runtime_apply(), self.lock:
            access.require_role('net-admin')
            self.ready(engine)
            groups = geoip_config.groups(service_firewall.policy(engine.running, self.namespace))
            if not groups:
                return {'text': 'No GeoIP address-groups remain configured.\n'}
            releases = {}
            changed = set()
            for name in group_feeds(groups, groups):
                active = self.datasets[name].metadata('active')
                release = downloaded.get(name, active)
                releases[name] = release
                if release and (active is None or active['sha1'] != release['sha1']):
                    changed.add(name)

            if not changed:
                message = 'GeoIP is unchanged; no sets updated.\n' if not warnings else 'No sets updated.\n'
                return {'text': ''.join(warnings) + message}

            affected = {key for key, feeds in groups.items() if changed.intersection(feeds)}
            bridge = referenced_sets(affected, nftables_bridge.references(service_firewall.policy(engine.running, self.namespace)))
            try:
                batch = self.statements(groups, affected, bridge, releases, 'nvyr_filter', selection)
                nftables.manager.apply(batch, service_firewall.directory(engine.store.directory, self.namespace), owner='geoip')
                for name in sorted(changed):
                    self.datasets[name].publish(releases[name])
            except RecoveryError:
                raise
            except Exception as error:
                for name in changed:
                    self.datasets[name].record('check', {'time': now(), 'error': str(error)})
                raise

            versions = ', '.join(f"{name} {releases[name]['release']}" for name in sorted(changed))
            return {'text': ''.join(warnings) + f'GeoIP updated to {versions}; refreshed {len(affected)} address-groups.\n'}

    @staticmethod
    def ready(engine):
        if engine.unhealthy:
            raise BusyError('GeoIP updates are unavailable until configuration recovery completes')
        if engine.busy:
            raise BusyError('A commit or rollback is in progress; retry the GeoIP update afterward')

    def status(self, engine):
        access.require_role('read-only')
        with engine.mutex, self.lock:
            datasets = {name: {key: dataset.metadata(key) for key in ('active', 'downloaded', 'check')}
                        for name, dataset in self.datasets.items()}
            groups = []
            definitions = lookup(service_firewall.policy(engine.running, self.namespace), ('firewall', 'group', 'address-group'), {})
            for family, names in sorted(definitions.items()):
                for name, definition in sorted(names.items()):
                    if 'geoip' in definition:
                        selectors = definition['geoip']
                        groups.append({'family': family, 'name': name, 'table': 'nvyr_filter',
                                       'countries': sorted(selectors.get('country', ())),
                                       'regions': sorted(selectors.get('region', ())),
                                       'asns': sorted(map(int, selectors.get('asn', ())))})
            # The original status fields describe the country feed. Both feeds are available by name.
            return dict(datasets['country'], datasets=datasets, groups=groups, attribution=ATTRIBUTION)


manager = Manager()
