"""Configuration syntax, dependency ordering and Quadlet rendering."""

import pytest

from nvyr.config_scripts.container import render_container
from nvyr.errors import RouterError, ValidationError
from tests.container_harness import verify_container


def pair(*relations):
    return {'name': {'DB': {'image': 'alpine'}, 'API': {
        'image': 'alpine', 'depends-on': {'DB': dict.fromkeys(relations, {})}}}}


def test_dependency_cli_and_quadlet(controller, engine, session):
    for command in (
            'set container name DB image alpine',
            'set container name DB notify healthy startup-timeout 3m',
            'set container name DB health-check command "pg_isready -q" interval 1d timeout 3s retries 2 start-period 0s',
            'set container name API image alpine',
            'set container name API depends-on DB required start-after'):
        controller.execute(command, session)
    assert 'DB' in dict(controller.completion('set container name API depends-on ', session)['candidates'])
    configuration = engine.schema.defaults(engine.view(session))['container']
    verify_container(configuration)
    api = render_container('API', configuration['name']['API'], 'alpine')
    assert 'Requires=nvyr-container-4442.service' in api and 'After=nvyr-container-4442.service' in api
    assert 'Notify=' not in api and 'HealthCmd=' not in api
    assert 'TimeoutStartSec=60s' in api
    db = render_container('DB', configuration['name']['DB'], 'alpine')
    assert 'Notify=healthy' in db and 'TimeoutStartSec=3m' in db
    assert 'HealthInterval=24h' in db and 'HealthStartPeriod=0s' in db
    assert 'HealthTimeout=3s' in db and 'HealthRetries=2' in db
    engine.commit(session)
    with pytest.raises(RouterError, match='referenced by'):
        controller.execute('delete container name DB', session)


def test_validate_dependency_graph():
    config = pair('required')
    config['name']['DB']['depends-on'] = {'API': {'wanted': {}}}
    verify_container(config)  # Mutual activation alone is not an ordering cycle.
    config['name']['DB']['network-container'] = 'API'
    config['name']['API']['depends-on']['DB']['start-after'] = {}
    with pytest.raises(ValidationError, match='ordering cycle'):
        verify_container(config)
    for target in ('API', 'missing'):
        config = pair('wanted')
        config['name']['API']['depends-on'] = {target: {'wanted': {}}}
        with pytest.raises(ValidationError, match='another configured container'):
            verify_container(config)

    config = pair('conflicts', 'start-before')
    with pytest.raises(ValidationError, match='both are enabled'):
        verify_container(config)
    config['name']['DB']['disable'] = {}
    verify_container(config)
