"""Run inside the target image, using its own schema and validators."""

from copy import deepcopy
import json
import sys

from nvyr.errors import RouterError
from nvyr.helpers.dependencies import Dependencies
from nvyr.schema import Schema
from nvyr.storage import unpack_saved, saved_document
from nvyr.upgrades import STEPS, section_versions


def migrate(document):
    configuration, metadata = unpack_saved(document)
    previous = metadata.get('section_versions', {})
    if not isinstance(previous, dict):
        raise ValueError('Invalid saved section versions')

    target = section_versions()
    for name, version in previous.items():
        if type(version) is not int or version < 1 or name not in target or version > target[name]:
            raise ValueError(f'Unsupported saved configuration version for {name}: {version}')

    configuration = deepcopy(configuration)
    migrated = {}
    for name, steps in STEPS.items():
        version = previous.get(name, 1)
        if version < target[name]:
            for current, step in enumerate(steps[version - 1:], start=version):
                try:
                    step(configuration)
                except (RouterError, ValueError) as error:
                    raise ValueError(f'{name} migration {current} -> {current + 1}: {error}') from error
            migrated[name] = [version, target[name]]

    schema = Schema.bundled()
    schema.validate_configuration(configuration)
    metadata = dict(metadata, section_versions=target, dependencies=Dependencies(schema).document(configuration))
    return {'saved': saved_document(configuration, metadata=metadata), 'migrated': migrated}


if __name__ == '__main__':
    try:
        json.dump(migrate(json.load(sys.stdin)), sys.stdout)
    except (RouterError, ValueError) as error:
        sys.exit(str(error))
