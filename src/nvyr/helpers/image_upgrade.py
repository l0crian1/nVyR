"""Preview target-image upgrade checks and configuration changes before installation."""

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from nvyr.errors import RouterError
from nvyr.helpers import accounts, pager
from nvyr.helpers.images import SAVED
from nvyr.render import yaml_diff
from nvyr.storage import read_saved, saved_document, unpack_saved

PACKAGE = Path('usr/lib/python3/dist-packages/nvyr/upgrades')


def check_source_paths(source):
    for path in (source / '.nvyr', source / SAVED):
        if path.is_symlink() or (path.exists() and (path.stat().st_uid != 0 or path.stat().st_mode & 0o022)):
            raise RouterError(f'Reserved source path is not protected: {path}')


def read_source(source):
    check_source_paths(source)
    saved = source / SAVED
    if not saved.is_file():
        return None

    configuration, metadata = read_saved(saved)
    return saved_document(configuration, metadata=metadata)


def with_accounts(saved, state):
    configuration, metadata = unpack_saved(saved)
    # Use the same durable login choice as a boot of the source image. An
    # unconfirmed change or unfinished transaction reverts to its prior accounts.
    for name, field in (('confirmed.json', 'before'), ('transaction.json', 'before'), ('state.json', 'configuration')):
        path = state / name
        if path.is_file():
            record = json.loads(path.read_text())
            if not isinstance(record, dict):
                raise RouterError(f'Cannot read durable accounts from {name}')
            running = record.get('startup_target', record.get(field))
            if not isinstance(running, dict):
                raise RouterError(f'Cannot read durable accounts from {name}')
            configuration = accounts.boot_configuration(configuration, running)
            break

    return saved_document(configuration, metadata=metadata)


def run_json(argv, document):
    result = subprocess.run(argv, input=json.dumps(document), capture_output=True, text=True)
    if result.returncode:
        raise RouterError(result.stderr.strip() or f'Upgrade command failed with exit status {result.returncode}')
    return json.loads(result.stdout)


def advisories(root, *, source, version, live, saved):
    context = {'source_directory': str(source), 'source_version': version, 'source_running': live, 'saved': saved}
    blocked = False
    for script in sorted((root / PACKAGE / 'checks').glob('*.py')):
        if script.name == '__init__.py':
            continue
        findings = run_json([sys.executable, '-I', '-B', str(script)], context)
        if not isinstance(findings, list):
            raise RouterError(f'Invalid upgrade check output from {script.name}')
        for finding in findings:
            if (not isinstance(finding, dict) or finding.get('level') not in ('info', 'stop')
                    or not isinstance(finding.get('message'), str) or not finding['message'].strip()):
                raise RouterError(f'Invalid upgrade finding from {script.name}')
            blocking = finding['level'] == 'stop'
            print(('Action required: ' if blocking else 'Upgrade notice: ') + finding['message'])
            blocked |= blocking

    if blocked:
        raise RouterError('Resolve the upgrade requirements above and retry the installation')


@dataclass
class Preview:
    source: dict
    saved: dict
    migrated: dict

    def check_source(self, source, state):
        saved = read_source(source)
        if saved is None or with_accounts(saved, state) != self.source:
            raise RouterError('Saved configuration or durable accounts changed after review. Retry the installation.')

    def display(self, confirm):
        if not self.migrated:
            return
        print('Configuration migrations:')
        for name, (old, new) in self.migrated.items():
            print(f'  {name}: {old} -> {new}')

        before, _ = unpack_saved(self.source)
        after, _ = unpack_saved(self.saved)
        if before != after and confirm('View the configuration changes?'):
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as stream:
                stream.write(yaml_diff(before, after))
                stream.flush()
                pager.show(stream.name)


def preview(root, saved, versions):
    # On live media we already run the target Python and schema.
    argv = [] if root == Path('/') else ['chroot', str(root)]
    argv += ['/usr/bin/python3', '-I', '-B']
    if versions is None:
        if (root / PACKAGE / '__main__.py').is_file():
            raise RouterError('Target image is missing configuration section versions in its manifest')
        # Pre-framework media can read baseline configurations. Validate with
        # its schema before retaining one, without inventing a reverse migration.
        configuration, metadata = unpack_saved(saved)
        previous = metadata.get('section_versions', {})
        if not isinstance(previous, dict) or any(type(v) is not int or v != 1 for v in previous.values()):
            raise RouterError('This image cannot migrate newer configuration formats. Boot the original image in GRUB.')
        run_json([*argv, '-c', 'import json, sys; from nvyr.schema import Schema; '
                  'Schema.bundled().validate_configuration(json.load(sys.stdin)); print("null")'],
                 configuration)
        result = dict(saved, _nvyr={k: v for k, v in metadata.items() if k != 'section_versions'})
        return Preview(saved, result, {})

    response = run_json([*argv, '-m', 'nvyr.upgrades'], saved)
    _, metadata = unpack_saved(response['saved'])
    if metadata.get('section_versions') != versions:
        raise RouterError('Target configuration versions disagree with the image manifest')
    return Preview(saved, response['saved'], response['migrated'])
