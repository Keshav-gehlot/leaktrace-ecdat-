import json

import pytest

from leaktrace.agent import Agent, main
from leaktrace.leakwatch import Index

from test_leakwatch import synthetic_doc


@pytest.fixture
def setup(tmp_path):
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    root = tmp_path / "Dropbox"
    root.mkdir()
    slept = []
    agent = Agent(Index.load(ix.export()), tmp_path / "out.jsonl", [root],
                  power=lambda: False, sleep=slept.append)
    return agent, root, slept


def findings(agent):
    return [json.loads(x) for x in agent.outbox.read_text().splitlines()] if agent.outbox.exists() else []


def test_copy_in_sync_folder_is_reported_without_content(setup):
    agent, root, _ = setup
    (root / "notes.txt").write_text("FWD: " + synthetic_doc(1).upper())
    (root / "shopping.txt").write_text(synthetic_doc(77))
    assert agent.scan_once()["findings"] == 1
    [f] = findings(agent)
    assert f["doc_id"] == "DOC-A" and len(f["sha384"]) == 96
    assert synthetic_doc(1)[:40] not in json.dumps(f)


def test_unchanged_files_are_not_read_again(setup):
    agent, root, _ = setup
    (root / "a.txt").write_text(synthetic_doc(1))
    assert agent.scan_once()["read"] == 1
    assert agent.scan_once()["read"] == 0
    assert len(findings(agent)) == 1


def test_changed_file_is_read_again(setup):
    agent, root, _ = setup
    p = root / "a.txt"
    p.write_text(synthetic_doc(77))
    agent.scan_once()
    p.write_text(synthetic_doc(1) + " edited")
    assert agent.scan_once()["read"] == 1


def test_skips_cycle_on_battery(setup):
    agent, root, _ = setup
    (root / "a.txt").write_text(synthetic_doc(1))
    agent.power = lambda: True
    assert agent.scan_once() == {"read": 0, "skipped": 0, "findings": 0, "skipped_battery": 1}
    assert not agent.outbox.exists()


def test_skips_large_hidden_and_non_text_files(setup):
    agent, root, _ = setup
    agent.max_size = 100
    (root / "big.txt").write_text(synthetic_doc(1))
    (root / "photo.jpg").write_text(synthetic_doc(1))
    (root / ".cache").mkdir()
    (root / ".cache" / "c.txt").write_text(synthetic_doc(1))
    assert agent.scan_once()["read"] == 0


def test_cpu_duty_cycle_is_respected(setup):
    agent, root, slept = setup
    ticks = iter([0.0, 0.2])
    agent.clock = lambda: next(ticks)
    (root / "a.txt").write_text(synthetic_doc(77))
    agent.scan_once()
    assert slept == [pytest.approx(0.2 * (1 / 0.05 - 1))]


def test_nothing_written_without_a_finding(setup):
    agent, root, _ = setup
    (root / "a.txt").write_text(synthetic_doc(77))
    agent.scan_once()
    assert not agent.outbox.exists()


def test_export_holds_fingerprints_not_text():
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    exported = json.dumps(ix.export())
    assert synthetic_doc(1)[:20] not in exported
    assert Index.load(ix.export()).match(synthetic_doc(1))[0].doc_id == "DOC-A"


def test_cli_once(tmp_path, capsys):
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    (tmp_path / "prints.json").write_text(json.dumps(ix.export()))
    (tmp_path / "w").mkdir()
    (tmp_path / "w" / "x.md").write_text(synthetic_doc(1))
    main(["--prints", str(tmp_path / "prints.json"), "--outbox", str(tmp_path / "o.jsonl"),
          "--root", str(tmp_path / "w"), "--once", "--run-on-battery"])
    assert json.loads(capsys.readouterr().out)["findings"] == 1
