"""Backups that were tried, request times, and what a fault says (ops.py)."""
import json
import os
import threading
import time
import urllib.error
import urllib.request

import pytest
from test_central import ADMIN, POLICY
from test_wording import report

from leaktrace import ops, privacy
from leaktrace.central import central_from_folder, make_server
from leaktrace.cli import main

PHRASE = "five unrelated words here"


@pytest.fixture
def home(tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    c = central_from_folder(str(folder / "leaktrace.db"), folder / "leaktrace-keys")
    c.set_policy(POLICY | {"backups": True})
    c.register_document("PLAN", "Plan", report(30), roles=["finance"])
    c.home = folder
    yield c
    c.db.conn.close()


def test_a_backup_of_a_running_server_opens_again_with_its_log_and_keys(home, tmp_path):
    file, before = tmp_path / "one.ltb", home.log.root()
    got = ops.backup(str(home.home / "leaktrace.db"), home.home / "leaktrace-keys", file, PHRASE)
    assert got["entries"] == home.log.size and got["changed_outside"] == 0 and got["database"]
    data = file.read_bytes()
    assert b"SQLite" not in data and b"PLAN" not in data and (home.home / "leaktrace-keys" / "master.seed").read_bytes() not in data
    if os.name == "posix":
        assert file.stat().st_mode & 0o077 == 0
    assert sorted(p.name for p in home.home.iterdir()) == ["leaktrace-keys", "leaktrace.db"] and not list(tmp_path.glob("*.part"))       # nothing readable is left behind
    home.create_account("Later", "finance")
    ops.restore(file, tmp_path / "again", PHRASE)
    c = central_from_folder(str(tmp_path / "again" / "leaktrace.db"), tmp_path / "again" / "leaktrace-keys")
    try:
        assert c.log.root(got["entries"]) == before and c.verify_log() and [d["doc_id"] for d in c.documents()] == ["PLAN"] and not c.accounts()
        assert c.log_signer.public_key() == home.log_signer.public_key()
    finally:
        c.db.conn.close()
    with pytest.raises(ops.BackupError, match="not empty"):
        ops.restore(file, tmp_path / "again", PHRASE)
    with pytest.raises(ops.BackupError, match="already"):
        ops.backup(str(home.home / "leaktrace.db"), home.home / "leaktrace-keys", file, PHRASE)


def test_a_backup_that_was_changed_cut_off_or_opened_with_another_passphrase_is_refused(home, tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "PIECE", 4096)
    file = tmp_path / "one.ltb"
    ops.backup(str(home.home / "leaktrace.db"), home.home / "leaktrace-keys", file, PHRASE)
    data, head, piece = file.read_bytes(), len(ops.MAGIC) + 23, 4096 + 16
    assert len(data) > head + 3 * piece
    one, two = data[head:head + piece], data[head + piece:head + 2 * piece]
    for n, (bad, why) in enumerate(((data[:-1] + bytes([data[-1] ^ 1]), "changed or cut off"), (data[:head + 2 * piece], "changed or cut off"), (data[:head] + two + one + data[head + 2 * piece:], "changed or cut off"),
                                    (b"x" + data, "not a LeakTrace backup"), (b"", "not a LeakTrace backup"))):
        file.write_bytes(bad)
        with pytest.raises(ops.BackupError, match=why):
            ops.check(file, PHRASE, tmp_path)
    file.write_bytes(data)
    with pytest.raises(ops.BackupError, match="wrong passphrase"):
        ops.check(file, PHRASE + "!", tmp_path)
    with pytest.raises(ops.BackupError, match="12 characters"):
        ops.check(file, "short", tmp_path)
    assert ops.check(file, PHRASE, tmp_path)["entries"] == home.log.size


def test_the_server_makes_one_backup_a_day_and_deletes_only_its_own_old_ones(home, tmp_path):
    folder, now = tmp_path / "backups", [1_800_000_000.0]
    home.clock = lambda: now[0]
    args = (home, str(home.home / "leaktrace.db"), home.home / "leaktrace-keys", folder, PHRASE)
    for day in range(ops.KEEP + 2):
        assert ops.daily(*args)["entries"] and home.backups["trouble"] == "" and home.backups["at"] == int(now[0])
        newest = max(folder.glob("*.ltb"), key=lambda f: f.name)
        os.utime(newest, (now[0], now[0]))
        assert ops.daily(*args) is None                     # not twice on one day
        if not day:
            (folder / "leaktrace-notes.txt").write_text("mine")
            (folder / "leaktrace-old.ltb").write_text("mine")
        now[0] += ops.EVERY
    assert sum(bool(ops.NAME.fullmatch(f.name)) for f in folder.iterdir()) == ops.KEEP and (folder / "leaktrace-notes.txt").exists() and (folder / "leaktrace-old.ltb").exists()


def test_no_backup_is_made_until_the_notice_tells_people_that_erased_data_stays_in_it(home, tmp_path, capsys):
    said = lambda: json.dumps(privacy.notice(home.policy()))
    assert "Encrypted backups" in said()
    home.set_policy(POLICY)
    assert "Encrypted backups" not in said()
    args = (home, str(home.home / "leaktrace.db"), home.home / "leaktrace-keys", tmp_path / "backups", PHRASE)
    assert ops.daily(*args) is None and "privacy notice" in home.backups["trouble"] and not (tmp_path / "backups").exists()
    home.set_policy(POLICY | {"backups": True})
    (tmp_path / "backups").write_text("a file where the folder should be")
    assert ops.daily(*args) is None and home.backups["trouble"].startswith("the last backup failed")
    row = json.loads(capsys.readouterr().err.splitlines()[-1])
    assert row["event"] == "backup.failed" and row["level"] == "error" and str(tmp_path) not in json.dumps(row)


def test_files_that_leaktrace_did_not_make_stop_no_backup(home, tmp_path, monkeypatch, capsys):
    keys = home.home / "leaktrace-keys"
    for name in (".DS_Store", "log.seed (copy)", "notes \u00fc.txt"):
        (keys / name).write_text("not a key")
    got = ops.backup(str(home.home / "leaktrace.db"), keys, tmp_path / "one.ltb", PHRASE)
    assert sorted(got["left_out"]) == sorted([".DS_Store", "log.seed (copy)", "notes \u00fc.txt"]) and got["entries"] == home.log.size
    ops.restore(tmp_path / "one.ltb", tmp_path / "again", PHRASE)
    assert {p.name for p in (tmp_path / "again" / "leaktrace-keys").iterdir()} == {p.name for p in keys.iterdir()} - set(got["left_out"])
    assert ops.daily(home, str(home.home / "leaktrace.db"), keys, tmp_path / "daily", PHRASE) and home.backups["trouble"] == "" and ".DS_Store" in home.backups["left_out"]
    monkeypatch.setenv("LEAKTRACE_BACKUP_PASSPHRASE", PHRASE)
    monkeypatch.delenv("LEAKTRACE_DB", raising=False)
    assert main(["backup", str(tmp_path / "two.ltb"), "--home", str(home.home)]) == 0 and ".DS_Store" in capsys.readouterr().err


def test_nothing_stays_behind_when_a_restore_fails(home, tmp_path):
    file, bad, to = tmp_path / "one.ltb", tmp_path / "bad.ltb", tmp_path / "new"
    ops.backup(str(home.home / "leaktrace.db"), home.home / "leaktrace-keys", file, PHRASE)
    bad.write_bytes(file.read_bytes()[:-1])
    for what, phrase, error in ((file, PHRASE + "!", ops.BackupError), (bad, PHRASE, ops.BackupError), (tmp_path / "nothere.ltb", PHRASE, FileNotFoundError)):
        with pytest.raises(error):
            ops.restore(what, to, phrase)
        assert not to.exists()
    to.mkdir()
    with pytest.raises(ops.BackupError, match="wrong passphrase"):
        ops.restore(file, to, PHRASE + "!")
    assert to.exists() and not list(to.iterdir())           # a folder that was there before stays
    ops.restore(file, to, PHRASE)                           # the second try, into the same folder
    assert (to / "leaktrace.db").exists() and (to / "leaktrace-keys" / "master.seed").exists()


@pytest.mark.parametrize("phrase", ["", "too short"])
def test_the_server_starts_without_a_usable_backup_passphrase_and_says_so(home, tmp_path, monkeypatch, capsys, phrase):
    monkeypatch.setenv("LEAKTRACE_BACKUP_FOLDER", str(tmp_path / "backups"))
    monkeypatch.setenv("LEAKTRACE_BACKUP_PASSPHRASE", phrase)
    assert ops.keep(home, str(home.home / "leaktrace.db"), home.home / "leaktrace-keys") is None
    assert "12 characters" in home.backups["trouble"] and "LEAKTRACE_BACKUP_PASSPHRASE" in capsys.readouterr().err and not (tmp_path / "backups").exists()


def test_backup_and_restore_on_the_command_line(home, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LEAKTRACE_BACKUP_PASSPHRASE", PHRASE)
    monkeypatch.delenv("LEAKTRACE_DB", raising=False)
    file = str(tmp_path / "x.ltb")
    assert main(["backup", file, "--home", str(home.home)]) == 0 and main(["backup", file, "--check"]) == 0
    assert main(["restore", file, "--to", str(tmp_path / "new")]) == 0
    assert "witnesses refuse a log that got shorter" in capsys.readouterr().out
    assert main(["restore", file, "--to", str(tmp_path / "new")]) == 1 and "NOT DONE" in capsys.readouterr().err
    assert main(["backup", str(tmp_path / "y.ltb"), "--home", str(tmp_path / "nothing")]) == 1


def get(base, path, token=""):
    try:
        with urllib.request.urlopen(urllib.request.Request(base + path, headers={"Authorization": "Bearer " + token})) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def until(done) -> None:
    for _ in range(200):
        if done():
            return
        time.sleep(.05)
    raise AssertionError("waited ten seconds for nothing")


def test_request_times_name_no_document_and_no_person_and_only_the_administrator_sees_them(home, monkeypatch, capsys):
    srv = make_server(home, ADMIN, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    assert get(base, "/health") == (200, {"ok": True})
    assert get(base, "/ops")[0] == 401 and get(base, "/ops", "no-such-token")[0] in (401, 403)
    get(base, "/documents/SECRET-PLAN/file?x=Asha", ADMIN)
    get(base, "/accounts/77/timeline", ADMIN)
    until(lambda: home.times.show()["requests"] == 5)       # a request is counted just after its answer has gone out
    status, got = get(base, "/ops", ADMIN)
    assert status == 200 and "SECRET-PLAN" not in json.dumps(got) and "Asha" not in json.dumps(got) and "77" not in json.dumps([k["kind"] for k in got["kinds"]])
    kinds = {k["kind"]: k for k in got["kinds"]}
    assert kinds["GET /health"]["count"] == 1 and kinds["GET /ops"]["refused"] == 2 and kinds["GET /accounts/*/timeline"]["refused"] == 1 and any(k.startswith("GET /documents/*") for k in kinds)
    assert all(k["p50_ms"] <= k["p95_ms"] <= k["most_ms"] for k in got["kinds"]) and got["failed"] == 0
    capsys.readouterr()
    monkeypatch.setattr(home, "accounts", lambda: 1 / 0)
    status, said = get(base, "/accounts", ADMIN)
    until(lambda: home.times.show()["failed"])
    time.sleep(.05)
    row = next(json.loads(x) for x in capsys.readouterr().err.splitlines() if x.startswith("{"))
    assert status == 500 and row["request"] == said["request"] and row["event"] == "request.failed" and row["kind"] == "GET /accounts" and set(row) <= {"at", "level", "service", "event", "request", "kind", "status", "ms"}
    srv.shutdown()
    srv.server_close()


def test_the_95th_percentile_is_taken_from_the_newest_requests():
    t = ops.Times("/log/head")
    for ms in range(1, 101):
        t.add("GET", "/log/head", 200, ms / 1000, "n")
    [k] = t.show()["kinds"]
    assert (k["p50_ms"], k["p95_ms"], k["most_ms"], k["count"]) == (50, 95, 100, 100)
    for _ in range(ops.NEWEST):
        t.add("GET", "/log/head", 200, .001, "n")
    [k] = t.show()["kinds"]
    assert k["p95_ms"] == 1 and k["count"] == 1100
    for n in range(600):
        t.add("GET", f"/log/{'x' * n}", 200, .001, "n")          # made-up addresses do not fill the memory
    assert len(t.kinds) < 10
