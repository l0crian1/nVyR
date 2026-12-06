"""Script-proposed values participate in the existing configd transaction."""

import pytest

from nvyr.engine import Engine
from nvyr.errors import ValidationError
from nvyr.tree import MISSING, Mutation, MutationJournal, lookup, overlay, projected_value
from tests.test_engine import set_


DEVICE = ('interfaces', 'dummy', 'dum0')
DESCRIPTION = DEVICE + ('description',)


@pytest.fixture
def generated(engine, monkeypatch):
    values = []

    def generate_missing(explicit, owner, state_directory):
        assert owner == 'dummy'
        if lookup(explicit, DEVICE) is not MISSING and lookup(explicit, DESCRIPTION) is MISSING:
            value = f'generated-{len(values) + 1}'
            values.append(value)
            yield DESCRIPTION, value

    monkeypatch.setattr(engine.modules['dummy'], 'generate_missing', generate_missing)
    return values


def test_check_retry_publish_save_and_replay(engine, session, generated, monkeypatch):
    module = engine.modules['dummy']
    seen = []

    def verify(configuration, context):
        seen.append(lookup(context.effective, DESCRIPTION))
        if not context.check_only and len(seen) == 2:
            raise ValidationError('try again')

    monkeypatch.setattr(module, 'verify', verify)
    set_(engine, session, 'interfaces dummy dum0')
    set_(engine, session, 'system host-name independent')
    assert engine.check(session)['results']['dummy']['success']
    assert lookup(engine.view(session), DESCRIPTION) is MISSING
    assert engine.store.read('boot.json') is None

    result = engine.commit(session)
    assert not result['results']['dummy']['success'] and result['results']['system']['success']
    assert lookup(engine.running, DEVICE) is MISSING
    assert lookup(engine.view(session), DESCRIPTION) == 'generated-2'
    assert engine.commit(session)['results']['dummy']['success']
    assert seen == ['generated-1', 'generated-2', 'generated-2']
    assert lookup(engine.store.read('state.json')['configuration'], DESCRIPTION) == 'generated-2'
    assert lookup(engine.store.historical(engine.commit_id, 0), DESCRIPTION) == 'generated-2'
    engine.save(session)
    boot = Engine(engine.schema, engine.modules, engine.store, boot_id='next')
    assert lookup(boot.running, DESCRIPTION) == 'generated-2'
    assert generated == ['generated-1', 'generated-2']


def test_unsaved_boot_generation_preserves_saved_intent_and_repair_candidate(engine, generated):
    saved = {'interfaces': {'dummy': {'dum0': {}}}, 'obsolete': {}}
    engine.store.write('boot.json', saved)
    boot = Engine(engine.schema, engine.modules, engine.store, boot_id='next')
    assert boot.startup_errors
    assert lookup(boot.running, DESCRIPTION) == 'generated-1'
    assert lookup(boot.view(boot.open('alice', 'console')), DESCRIPTION) == 'generated-1'
    assert boot.store.read('boot.json') == saved


@pytest.mark.parametrize(('path', 'value'), [
    (('system', 'host-name'), 'wrong-owner'),
    (('interfaces', 'dummy', 'dum9', 'description'), 'missing-parent'),
    (DEVICE + ('mtu',), 'invalid'),
    (DEVICE + ('descr',), 'abbreviated'),
    (DEVICE + ('address',), '192.0.2.1/32'),
    (DESCRIPTION, 'duplicate'),
])
def test_invalid_proposals_are_atomic_per_owner(engine, session, monkeypatch, path, value):
    monkeypatch.setattr(engine.modules['dummy'], 'generate_missing',
                        lambda explicit, owner, state_directory: [(DESCRIPTION, 'partial'), (path, value)])
    set_(engine, session, 'interfaces dummy dum0')
    set_(engine, session, 'system host-name independent')
    assert not engine.check(session)['results']['dummy']['success']
    assert not engine.commit(session)['results']['dummy']['success']
    assert lookup(engine.view(session), DESCRIPTION) is MISSING
    assert engine.running == {'system': {'host-name': 'independent'}}

    boot = Engine(engine.schema, engine.modules, engine.store, defer_startup=True, boot_id='next')
    engine.store.write('boot.json', engine.view(session))
    boot.startup()
    assert boot.startup_results['dummy'] == 'Failed'
    assert boot.running == engine.running


def test_explicit_values_and_confirmed_rollback(engine, session, monkeypatch):
    monkeypatch.setattr(engine.modules['dummy'], 'generate_missing',
                        lambda explicit, owner, state_directory: [(DESCRIPTION, 'generated')])
    set_(engine, session, 'interfaces dummy dum0 description original')
    engine.commit(session)
    assert lookup(engine.running, DESCRIPTION) == 'original'
    engine.mutate(session, 'delete', DESCRIPTION)
    engine.clock = lambda: 0
    engine.commit(session, minutes=1, confirmed_minutes=1)
    assert lookup(engine.running, DESCRIPTION) == 'generated'
    engine.clock = lambda: 61
    engine.tick()
    assert lookup(engine.running, DESCRIPTION) == 'original'


def test_failed_commit_rebases_fill_onto_another_sessions_explicit_value(engine, session, generated, monkeypatch):
    set_(engine, session, 'interfaces dummy dum0 mtu 1400')
    with monkeypatch.context() as patch:
        def fail(configuration, context):
            raise ValidationError('try again')
        patch.setattr(engine.modules['dummy'], 'verify', fail)
        assert not engine.commit(session)['results']['dummy']['success']

    other = engine.open('bob', 'pts/2')
    engine.request_lock(other, session.id)
    set_(engine, other, 'interfaces dummy dum0 description explicit')
    engine.commit(other)
    engine.request_lock(session, other.id)
    assert lookup(engine.view(session), DESCRIPTION) == 'explicit'
    engine.commit(session, expected_id=engine.commit_id)
    assert lookup(engine.running, DEVICE) == {'mtu': '1400', 'description': 'explicit'}
    assert generated == ['generated-1']


def test_pending_fill_cannot_recreate_a_deleted_parent():
    edits = MutationJournal([Mutation('fill', DESCRIPTION, 'generated', 'dummy')])
    assert overlay({}, edits) == {}
    for path in (DEVICE, DESCRIPTION):
        assert projected_value({}, edits, path) is MISSING


def test_regenerating_original_value_skips_unchanged_owner(engine, session, monkeypatch):
    set_(engine, session, 'interfaces dummy dum0 description same')
    engine.commit(session)
    monkeypatch.setattr(engine.modules['dummy'], 'generate_missing', lambda explicit, owner, state_directory: [(DESCRIPTION, 'same')])
    engine.mutate(session, 'delete', DESCRIPTION)
    set_(engine, session, 'system host-name router')
    assert set(engine.commit(session)['results']) == {'system'}
    assert lookup(engine.running, DESCRIPTION) == 'same'


def test_schedule_reuses_checked_value_and_keeps_new_edits(engine, session, generated):
    set_(engine, session, 'interfaces dummy dum0 description original')
    engine.commit(session)
    engine.mutate(session, 'delete', DESCRIPTION)
    engine.clock = lambda: 0
    engine.schedule_commit(session, 1)
    set_(engine, session, 'interfaces dummy dum0 mtu 1400')
    engine.clock = lambda: 61
    engine.tick()
    assert generated == ['generated-1']
    assert lookup(engine.running, DEVICE) == {'description': 'generated-1'}
    assert lookup(engine.view(session), DEVICE) == {'description': 'generated-1', 'mtu': '1400'}
