"""Dependency transactions and health-based readiness on real Quadlet units."""

from copy import deepcopy
from shlex import join

import pytest

from nvyr.errors import RouterError
from nvyr.helpers.container_config import unit_name
from nvyr.helpers.process import cmd
from smoketests.assertions import assert_container_restarted, assert_container_running
from tests.test_containers_live import IMAGE, inspect, pytestmark, runtime


def workload(script):
    script += '; trap "exit 0" TERM; while :; do sleep 0.2; done'
    return {'image': IMAGE, 'command': 'sh', 'argument': join(['-ec', script]),
            'restart-policy': 'no'}


def test_required_provider_readiness_and_replacement(runtime, tmp_path):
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
    before = inspect('API')['Id']

    desired['name']['DB']['environment'] = {'RECONFIG': {'value': 'yes'}}
    runtime.apply(runtime.generate(desired))
    assert inspect('API')['State']['Running']
    assert inspect('API')['Id'] != before

    broken = deepcopy(desired)
    broken['name']['DB']['health-check']['command'] = 'false'
    broken['name']['DB']['startup-timeout'] = '3s'
    with pytest.raises(RouterError, match='previous configuration restored'):
        runtime.apply(runtime.generate(broken))
    assert inspect('API')['State']['Running']
    assert inspect('DB')['State']['Health']['Status'] == 'healthy'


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
    assert cmd(['systemctl', 'show', capture_unit, '-P', 'ActiveState']).strip() == 'inactive'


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


def test_unavailable_dependency_at_boot_leaves_unrelated_container_running(runtime):
    desired = {'name': {'DB': {**workload('true'), 'disable': {}},
                        'APP': {**workload('true'), 'depends-on': {'DB': {'required': {}, 'start-after': {}}}},
                        'OTHER': workload('true')}}
    messages = []
    runtime.report = messages.append
    runtime.apply(runtime.generate(desired, recovery=True))
    # A failed start job can report before the independent service finishes starting.
    assert_container_running('OTHER')
    assert any('unavailable' in message for message in messages)
