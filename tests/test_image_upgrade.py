"""Upgrade behavior shared by installed and live-media installers."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from nvyr.errors import RouterError
from nvyr.helpers import image_upgrade, installation
from nvyr.helpers.images import SAVED
from nvyr.storage import atomic_json, saved_document
from nvyr.upgrades import STEPS, section_versions
from nvyr.upgrades.__main__ import migrate


@pytest.mark.parametrize('start', [None, 2, 3])
def test_section_steps_resume_at_saved_version_and_validate_target(monkeypatch, start):
    calls = []

    def first(configuration):
        calls.append(1)
        configuration['system']['intermediate'] = configuration['system'].pop('old-name')

    def second(configuration):
        calls.append(2)
        configuration['system']['host-name'] = configuration['system'].pop('intermediate')

    monkeypatch.setitem(STEPS, 'system', (first, second))
    field = {None: 'old-name', 2: 'intermediate', 3: 'host-name'}[start]
    metadata = {'extra': 'keep', 'dependencies': {'obsolete': {}},
                'section_versions': {'container': section_versions()['container']}}
    if start is not None:
        metadata['section_versions']['system'] = start
    saved = saved_document({'system': {field: 'router'}}, metadata=metadata)
    original = deepcopy(saved)
    result = migrate(saved)

    assert saved == original
    assert calls == {None: [1, 2], 2: [2], 3: []}[start]
    assert result['migrated'] == ({} if start == 3 else {'system': [start or 1, 3]})
    assert result['saved']['system'] == {'host-name': 'router'}
    assert result['saved']['_nvyr']['section_versions'] == section_versions()
    assert result['saved']['_nvyr']['extra'] == 'keep'
    assert 'obsolete' not in result['saved']['_nvyr']['dependencies']
    assert migrate(result['saved']) == dict(result, migrated={})


@pytest.mark.parametrize('versions', [{'firewall': 2}, {'system': True}, {'system': 0}, [], {'unknown': 1}])
def test_unsupported_section_versions(versions):
    with pytest.raises(ValueError, match='version'):
        migrate(saved_document({}, metadata={'section_versions': versions}))


def test_migration_stops_on_manual_step_or_invalid_target(monkeypatch):
    saved = saved_document({'system': {'old-name': 'router'}})

    def manual(configuration):
        raise ValueError('Choose a new name and save')

    with pytest.raises(RouterError, match='Unknown configuration key system old-name'):
        migrate(saved)

    monkeypatch.setitem(STEPS, 'system', (manual,))
    with pytest.raises(ValueError, match='system migration 1 -> 2: Choose a new name and save'):
        migrate(saved)


@pytest.mark.parametrize('blocked', [True, False])
def test_target_advisories_before_install_questions(tmp_path, monkeypatch, capsys, blocked):
    directory = tmp_path / image_upgrade.PACKAGE / 'checks'
    directory.mkdir(parents=True)
    source = tmp_path / 'config'
    saved = saved_document({'system': {'host-name': 'router'}})
    atomic_json(source / SAVED, saved)

    for name, level in [('a', 'stop' if blocked else 'info'), ('b', 'info')]:
        (directory / (name + '.py')).write_text(
            'import json, sys\n'
            'from pathlib import Path\n'
            'context = json.load(sys.stdin)\n'
            'assert context["source_version"] == "0.6.0" and not context["source_running"]\n'
            'assert Path(context["source_directory"]).is_dir()\n'
            'assert context["saved"]["system"]["host-name"] == "router"\n'
            f'print(json.dumps([{{"level": "{level}", "message": "{name}"}}]))\n'
        )

    asked = []
    monkeypatch.setattr(installation, 'ask_name', lambda *args: asked.append('name') or 'next')
    monkeypatch.setattr(installation, 'choose', lambda *args: 1)
    def review():
        return installation.review_configuration(tmp_path, {}, {}, source, version='0.6.0',
            live=False, prompt='Configuration?', choices=['Retain', 'Factory'])

    if blocked:
        with pytest.raises(RouterError, match='Resolve the upgrade requirements'):
            review()
        assert not asked
    else:
        assert review() == ('next', None)
        assert asked == ['name']
    lines = capsys.readouterr().out.splitlines()
    assert lines == [('Action required: a' if blocked else 'Upgrade notice: a'), 'Upgrade notice: b']
    assert json.loads((source / SAVED).read_text()) == saved


@pytest.mark.parametrize('answer', [True, False])
def test_preview_displays_only_requested_diff(monkeypatch, capsys, answer):
    before = saved_document({'system': {'a': 'value'}})
    after = saved_document({'system': {'b': 'value'}})
    plan = image_upgrade.Preview(before, after, {'system': [1, 2]})
    paged = []
    monkeypatch.setattr(image_upgrade.pager, 'show', lambda path: paged.append(Path(path).read_text()))
    plan.display(lambda prompt: answer)
    assert capsys.readouterr().out.splitlines() == ['Configuration migrations:', '  system: 1 -> 2']
    assert bool(paged) is answer
    if answer:
        assert 'system / a' in paged[0] and 'system / b' in paged[0]
        assert '_nvyr' not in paged[0]


@pytest.mark.parametrize('pending', ['state.json', 'transaction.json', 'confirmed.json'])
def test_retains_durable_login_without_unsaved_router_changes(tmp_path, pending):
    saved = saved_document({'system': {'host-name': 'saved', 'login': {'user': {}}}})
    names = ['state.json', 'transaction.json', 'confirmed.json']
    for name in names[:names.index(pending) + 1]:
        tree = {'system': {'host-name': 'unsaved', 'login': {'user': {name: {}}}}}
        atomic_json(tmp_path / name, {'configuration' if name == 'state.json' else 'before': tree})

    actual = image_upgrade.with_accounts(saved, tmp_path)
    assert actual['system'] == {'host-name': 'saved', 'login': {'user': {pending: {}}}}
