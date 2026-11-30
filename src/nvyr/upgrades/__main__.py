"""Run inside the target image, using its own schema and validators."""

import json
import sys

from nvyr.errors import RouterError
from nvyr.helpers.dependencies import Dependencies
from nvyr.schema import Schema
from nvyr.storage import unpack_saved, saved_document
from nvyr.upgrades.migration import advance


def migrate(document):
    configuration, metadata = unpack_saved(document)
    configuration, target, migrated = advance(configuration, metadata.get('section_versions', {}))

    schema = Schema.bundled()
    schema.validate_configuration(configuration)
    metadata = dict(metadata, section_versions=target, dependencies=Dependencies(schema).document(configuration))
    return {'saved': saved_document(configuration, metadata=metadata), 'migrated': migrated}


if __name__ == '__main__':
    try:
        json.dump(migrate(json.load(sys.stdin)), sys.stdout)
    except (RouterError, ValueError) as error:
        sys.exit(str(error))
