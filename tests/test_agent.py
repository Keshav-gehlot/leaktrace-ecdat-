import json
from pathlib import Path

import pytest
from test_leakwatch import synthetic_doc

from leaktrace.agent import Agent, main
from leaktrace.leakwatch import Index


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


def test_a_file_in_use_is_read_the_next_time(setup, monkeypatch):
    agent, root, _ = setup
    (root / "open.txt").write_text(synthetic_doc(1))
    real, busy = Path.open, [True]

    def opened(self, *a, **k):
        if self.name == "open.txt" and busy:
            raise PermissionError(13, "in use by another program")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "open", opened)
    s = agent.scan_once()
    assert s["locked"] == 1 and s["read"] == 0 and not findings(agent)
    busy.clear()
    assert agent.scan_once()["findings"] == 1


def test_skips_cycle_on_battery(setup):
    agent, root, _ = setup
    (root / "a.txt").write_text(synthetic_doc(1))
    agent.power = lambda: True
    assert agent.scan_once() == {"read": 0, "skipped": 0, "unreadable": 0, "findings": 0, "skipped_battery": 1}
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


# --- macOS power, DOCX text, low-priority service files ---------------------
def make_docx(path, text):
    import zipfile
    from xml.sax.saxutils import escape
    paras = "".join(f"<w:p><w:r><w:t>{escape(line)}</w:t></w:r></w:p>" for line in text.split(". "))
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f'<w:document xmlns:w="x"><w:body>{paras}</w:body></w:document>')


def test_pmset_output_is_read():
    from leaktrace.agent import pmset_on_battery
    assert pmset_on_battery("Now drawing from 'Battery Power'\n -InternalBattery-0\t80%") is True
    assert pmset_on_battery("Now drawing from 'AC Power'\n") is False
    assert pmset_on_battery("") is None
    assert pmset_on_battery("Now drawing from 'UPS Power'") is None


def test_copy_inside_a_docx_is_reported(setup):
    agent, root, _ = setup
    make_docx(root / "report.docx", synthetic_doc(1))
    make_docx(root / "other.docx", synthetic_doc(9))
    assert agent.scan_once()["findings"] == 1
    (f,) = findings(agent)
    assert f["path"].endswith("report.docx") and "text" not in f


def test_text_named_docx_is_still_read_and_a_broken_docx_is_counted(setup):
    agent, root, _ = setup
    (root / "fake.docx").write_text(synthetic_doc(1))            # plain text named .docx
    import zipfile
    with zipfile.ZipFile(root / "empty.docx", "w") as z:          # a zip without word/document.xml
        z.writestr("x.txt", "nothing")
    stats = agent.scan_once()
    assert (stats["findings"], stats["read"], stats["unreadable"]) == (1, 1, 1)


def test_service_files_run_at_lowest_priority_without_the_token(capsys):
    main(["--server", "https://lt.example.org", "--outbox", "/var/q.jsonl", "--token-file", "/home/a/.lt-token",
          "--print-service", "systemd"])
    unit = capsys.readouterr().out
    for line in ("Nice=19", "IOSchedulingClass=idle", "CPUQuota=5%"):
        assert line in unit
    assert "--token-file /home/a/.lt-token" in unit and "--print-service" not in unit
    main(["--print-service=launchd", "--server", "https://lt.example.org", "--outbox", "/q.jsonl"])
    plist = capsys.readouterr().out
    assert "<key>LowPriorityIO</key><true/>" in plist and "<integer>19</integer>" in plist
    assert "print-service" not in plist and "LEAKTRACE_DEVICE_TOKEN" not in plist
    import xml.dom.minidom
    xml.dom.minidom.parseString(plist)                                # well-formed


def test_unknown_service_kind_is_refused():
    from leaktrace.agent import service_file
    with pytest.raises(ValueError):
        service_file("cron", [])


def test_token_file_is_used_for_the_server(tmp_path, monkeypatch):
    import leaktrace.agent as ag
    seen = []
    monkeypatch.setattr(ag, "_http", lambda s, tok, m, p, b=None: seen.append(tok) or {})
    monkeypatch.setattr(ag, "lowest_priority", lambda: None)
    (tmp_path / "tok").write_text("device-token-123\n")
    ag.main(["--server", "https://lt.example.org", "--token-file", str(tmp_path / "tok"),
             "--outbox", str(tmp_path / "q.jsonl"), "--root", str(tmp_path), "--once", "--run-on-battery"])
    assert seen == ["device-token-123"]
