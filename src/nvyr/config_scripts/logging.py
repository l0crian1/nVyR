"""Configure early file collectors independently of packet-filter installation."""

from pathlib import Path
import ssl

from nvyr.helpers import frr_reload, logging_formatters, logging_runtime
from nvyr.errors import RouterError, ValidationError
from nvyr.tree import lookup


def inputs(tree):
    return {'options': lookup(tree, ('system', 'logging'), {}),
            'accounts': lookup(tree, ('system', 'service-account'), {}),
            'namespaces': tuple(lookup(tree, ('service-vrf', 'name'), {}))}


def get_config(context):
    return {'logging': inputs(context.effective), 'previous': inputs(context.previous_effective)}


def verify(configuration, context):
    for name, options in lookup(configuration['logging'], ('options', 'service'), {}).items():
        # An override must specify a threshold; an empty service has no effect.
        if 'level' not in options:
            raise ValidationError(f'system logging service {name}: level is required')

    for name, remote in lookup(configuration['logging'], ('options', 'remote'), {}).items():
        label = f'system logging remote {name}'
        # Every forwarding action needs a destination, even with default transport.
        if not remote.get('address'):
            raise ValidationError(f'{label}: address is required')
        # Plain TCP and UDP cannot authenticate a TLS peer.
        if 'tls' in remote and remote.get('transport') != 'tls':
            raise ValidationError(f'{label}: TLS settings require transport tls')
        # Validate the trust bundle locally; a collector can be offline at commit time.
        ca = remote.get('tls', {}).get('ca-certificate')
        if ca:
            if not Path(ca).is_file():
                raise ValidationError(f'{label}: CA certificate must be a readable PEM file: {ca}')
            try:
                ssl.create_default_context(cafile=ca)
            except (ValueError, OSError) as error:
                raise ValidationError(f'{label}: invalid CA certificate {ca}: {error}') from error


def generate(configuration, context):
    return {
        'files': logging_formatters.render(**configuration['logging']),
        'previous_files': logging_formatters.render(**configuration['previous']),
        'frr': {'global': ['log syslog']},
    }


def apply(prepared, context):
    try:
        logging_runtime.install(prepared['files'])
        # FRR retains daemon names and severities; the collector owns thresholds.
        frr_reload.manager.apply('logging', prepared['frr'], context.state_directory,
                                 adapter=logging_runtime.FrrLogging())
    except Exception as error:
        try:
            logging_runtime.install(prepared['previous_files'])
        except Exception as restore_error:
            raise RouterError(f'Logging apply failed ({error}); restoration failed: {restore_error}') from restore_error
        raise RouterError(f'Logging apply failed; previous configuration restored: {error}') from error
