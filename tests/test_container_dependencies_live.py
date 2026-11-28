"""Dependency transactions and health-based readiness on real Quadlet units."""

from copy import deepcopy
from shlex import join

import pytest

from nvyr.errors import RouterError
from nvyr.helpers.container_config import unit_name
from nvyr.helpers.process import cmd
from smoketests.assertions import assert_container_restarted, assert_container_running
from smoketests.support import wait_for
from tests.test_containers_live import IMAGE, async_runtime, inspect, pytestmark, runtime


def workload(script):
    script += '; trap "exit 0" TERM; while :; do sleep 0.2; done'
    return {'image': IMAGE, 'command': 'sh', 'argument': join(['-ec', script]),
            'restart-policy': 'no'}


def test_required_provider_health_failure_keeps_configuration(runtime, tmp_path):
    volume = {'DATA': {'source': str(tmp_path), 'destination': '/data'}}
    db = {**workload('sleep 2; touch /data/listening'), 'volume': volume,
          'notify': 'healthy', 'startup-timeout': '15s',
          'health-check': {'command': 'test -n "$PATH" && test -f /data/listening && printf %s ready >/data/check',
                           'interval': '1s', 'timeout': '2s', 'start-period': '1s', 'retries': '2'}}
    api = {**workload('test "$(cat /data/check)" = ready'), 'volume': volume,
           'depends-on': {'DB': {'start-after': {}, 'required': {}}}}
    desired = {'name': {'API': api, 'DB': db}}

    runtime.apply(runtime.generate(desired))
    assert inspect('API')['State']['Running']
    assert inspect('DB')['State']['Health']['Status'] == 'healthy'

    broken = deepcopy(desired)
    broken['name']['DB']['health-check']['command'] = 'false'
    broken['name']['DB']['startup-timeout'] = '3s'
    broken['name']['OTHER'] = workload('true')
    runtime.apply(runtime.generate(broken))
    assert runtime.read()['configuration'] == broken
    assert inspect('OTHER')['State']['Running']
    assert cmd(['systemctl', 'show', unit_name('DB') + '.service', '-P', 'Result']).strip() == 'timeout'
    assert cmd(['systemctl', 'show', unit_name('API') + '.service', '-P', 'ActiveState']).strip() == 'inactive'


def test_native_relationships_and_disabled_conflict(runtime):
    api = workload('true')
    api['depends-on'] = {
        'DB': dict.fromkeys(('required', 'wanted', 'requisite', 'binds-to', 'part-of', 'start-after'), {}),
        'AGENT': {'upholds': {}, 'start-before': {}},
        'OLD': {'conflicts': {}},
    }
    capture = {**workload('true'), 'depends-on': {'AGENT': {'stop-with': {}}}}
    desired = {'name': {'API': api, 'DB': workload('true'), 'AGENT': workload('true'), 'CAPTURE': capture,
                        'OLD': {**workload('true'), 'disable': {}}}}
    runtime.apply(runtime.generate(desired))
    unit = unit_name('API') + '.service'
    for target, properties in (
            ('DB', ('After', 'Requires', 'Wants', 'Requisite', 'BindsTo', 'PartOf')),
            ('AGENT', ('Before', 'Upholds')), ('OLD', ('Conflicts',))):
        for prop in properties:
            assert unit_name(target) + '.service' in cmd(['systemctl', 'show', unit, '-P', prop]).split()

    before = inspect('AGENT')['Id']
    cmd(['podman', 'exec', 'AGENT', 'kill', '-TERM', '1'])
    assert_container_restarted('AGENT', before)

    capture_unit = unit_name('CAPTURE') + '.service'
    assert unit_name('AGENT') + '.service' in cmd(['systemctl', 'show', capture_unit, '-P', 'StopPropagatedFrom']).split()
    wait_for(lambda: cmd(['systemctl', 'show', capture_unit, '-P', 'ActiveState']).strip(),
             lambda state: state == 'inactive', description='CAPTURE to stop with AGENT')


def test_image_health_check_gates_namespace_consumer(runtime, tmp_path):
    image = 'localhost/nvyr-health-test:local'
    (tmp_path / 'Containerfile').write_text(f'FROM {IMAGE}\nHEALTHCHECK --interval=1s CMD test -f /tmp/ready\n')
    cmd(['podman', 'build', '--pull=never', '--format', 'docker', '-t', image, str(tmp_path)], timeout=60)
    try:
        provider = {**workload('sleep 2; touch /tmp/ready'), 'image': image, 'notify': 'healthy'}
        desired = {'name': {'VPN': provider, 'CLIENT': {**workload('true'), 'network-container': 'VPN'}}}
        runtime.apply(runtime.generate(desired))
        previous = inspect('CLIENT')['Id']
        runtime.restart('VPN')
        assert inspect('CLIENT')['Id'] != previous
        assert inspect('VPN')['State']['Health']['Status'] == 'healthy'
    finally:
        runtime.apply(runtime.generate({}))
        cmd(['podman', 'rmi', image])


def test_requisite_at_boot_and_on_individual_start(runtime):
    db = {**workload('sleep 1; touch /tmp/ready'), 'notify': 'healthy',
          'health-check': {'command': 'test -f /tmp/ready', 'interval': '1s'}}
    app = {**workload('true'), 'depends-on': {'DB': {'requisite': {}, 'start-after': {}}}}
    runtime.apply(runtime.generate({'name': {'APP': app, 'DB': db}}, recovery=True))
    assert inspect('APP')['State']['Running']

    cmd(['systemctl', 'stop', unit_name('DB') + '.service'])
    with pytest.raises(RouterError):
        runtime.restart('APP')
    assert cmd(['systemctl', 'show', unit_name('DB') + '.service', '-P', 'ActiveState']).strip() == 'inactive'


@pytest.mark.parametrize('db', [
    {**workload('true'), 'disable': {}},
    {**workload('true'), 'notify': 'healthy', 'startup-timeout': '3s',
     'health-check': {'command': 'false', 'interval': '1s'}},
], ids=['disabled', 'unhealthy'])
def test_unavailable_dependency_at_boot_leaves_unrelated_container_running(runtime, db):
    desired = {'name': {'DB': db,
                        'APP': {**workload('true'), 'depends-on': {'DB': {'required': {}, 'start-after': {}}}},
                        'OTHER': workload('true')}}
    runtime.apply(runtime.generate(desired, recovery=True))
    assert_container_running('OTHER')
    assert cmd(['systemctl', 'show', unit_name('APP') + '.service', '-P', 'ActiveState']).strip() == 'inactive'
    if 'notify' in db:
        assert cmd(['systemctl', 'show', unit_name('DB') + '.service', '-P', 'Result']).strip() == 'timeout'


@pytest.mark.parametrize('recovery', [False, True], ids=['commit', 'boot'])
def test_configuration_returns_before_provider_is_ready(async_runtime, tmp_path, recovery):
    db = {**workload('true'), 'notify': 'healthy', 'startup-timeout': '60s',
          'health-check': {'command': 'test -f /data/ready', 'interval': '1s'},
          'volume': {'DATA': {'source': str(tmp_path), 'destination': '/data'}}}
    app = {**workload('true'), 'depends-on': {'DB': {'required': {}, 'start-after': {}}}}
    desired = {'name': {'DB': db, 'APP': app, 'OTHER': workload('true')}}

    async_runtime.apply(async_runtime.generate(desired, recovery=recovery))
    assert_container_running('OTHER')
    assert cmd(['systemctl', 'show', unit_name('DB') + '.service', '-P', 'ActiveState']).strip() == 'activating'
    assert async_runtime.read()['configuration'] == desired

    (tmp_path / 'ready').touch()
    assert_container_running('APP')


def test_conflicting_workloads_do_not_block_independent_boot(runtime):
    desired = {'name': {'A': {**workload('true'), 'depends-on': {'B': {'conflicts': {}}}},
                        'B': workload('true'), 'OTHER': workload('true')}}
    runtime.apply(runtime.generate(desired, recovery=True))
    assert_container_running('OTHER')
    assert runtime.read()['configuration'] == desired
    states = [cmd(['systemctl', 'show', unit_name(name) + '.service', '-P', 'ActiveState']).strip()
              for name in ('A', 'B')]
    assert states.count('active') == 1
