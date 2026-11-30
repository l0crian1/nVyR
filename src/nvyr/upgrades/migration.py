"""Apply ordered saved-format changes, isolating writes from a failed step."""

from copy import deepcopy
import logging

from nvyr.errors import RouterError
from nvyr.upgrades import STEPS, section_versions

log = logging.getLogger(__name__)


class ManualChange(ValueError):
    """A migration needs operator input at a particular configuration path."""

    def __init__(self, path, message):
        self.path = tuple(path)
        super().__init__(f'{" ".join(self.path)}: {message}')


def advance(configuration, previous, *, failures=None):
    """Return the converted tree and reached versions. Boot collects per-section errors."""
    target = section_versions()
    if not isinstance(previous, dict):
        raise ValueError('Invalid saved section versions')
    unknown = previous.keys() - target.keys()
    if unknown:
        raise ValueError(f'Unknown saved configuration section version: {", ".join(sorted(unknown))}')

    reached = {}
    migrated = {}
    for name, steps in STEPS.items():
        start = previous.get(name, 1)
        current = start
        try:
            if type(start) is not int or not 1 <= start <= target[name]:
                raise ValueError(f'Unsupported saved configuration version for {name}: {start}')

            while current < target[name]:
                # A step can also update references owned by other sections.
                # Publish those writes only after the whole step succeeds.
                updated = deepcopy(configuration)
                steps[current - 1](updated)
                configuration = updated
                current += 1
        except Exception as error:
            message = f'{name} migration {current} -> {target[name]}: {error}'
            if failures is None:
                raise ValueError(message) from error
            failures[name] = (getattr(error, 'path', ()), message)
            log.error('%s', message, exc_info=not isinstance(error, (ValueError, RouterError)))

        reached[name] = current
        if current != start:
            migrated[name] = [start, current]

    return configuration, reached, migrated
