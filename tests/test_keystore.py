import os
import sys

import pytest

from leaktrace.central import central_from_folder
from leaktrace.cli import main
from leaktrace.keystore import ENV, seed

PASS = "correct horse battery"


@pytest.fixture(autouse=True)
def no_passphrase(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)


def files(folder):
    return sorted(p.name for p in folder.iterdir())


def test_encrypted_seed_is_stable_and_not_readable_in_the_file(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, PASS)
    s = seed(tmp_path / "k", "log")
    assert seed(tmp_path / "k", "log") == s and len(s) == 32
    assert files(tmp_path / "k") == ["log.seed.enc"]
    assert s not in (tmp_path / "k" / "log.seed.enc").read_bytes()


def test_wrong_or_missing_passphrase_never_makes_a_new_key(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, PASS)
    seed(tmp_path, "log")
    before = (tmp_path / "log.seed.enc").read_bytes()
    monkeypatch.setenv(ENV, "another long passphrase")
    with pytest.raises(SystemExit, match="wrong passphrase"):
        seed(tmp_path, "log")
    monkeypatch.delenv(ENV)
    with pytest.raises(SystemExit, match="encrypted"):
        seed(tmp_path, "log")
    assert files(tmp_path) == ["log.seed.enc"] and (tmp_path / "log.seed.enc").read_bytes() == before


def test_swapped_or_truncated_key_files_are_refused(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, PASS)
    seed(tmp_path, "log")
    (tmp_path / "master.seed.enc").write_bytes((tmp_path / "log.seed.enc").read_bytes())
    with pytest.raises(SystemExit, match="wrong passphrase, or the key file was changed"):
        seed(tmp_path, "master")                         # another key's file under this name
    (tmp_path / "log.seed.enc").write_bytes(b"short")
    with pytest.raises(SystemExit, match="not a LeakTrace key file"):
        seed(tmp_path, "log")


def test_short_passphrase_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, "short")
    with pytest.raises(SystemExit, match="at least 12"):
        seed(tmp_path, "log")
    assert files(tmp_path) == []


def test_protect_keys_keeps_the_same_server_identity(tmp_path, monkeypatch, capsys):
    keys, db = tmp_path / "k", str(tmp_path / "c.db")
    c = central_from_folder(db, keys)
    trust, master = c.trust(), seed(keys, "master")
    c.db.conn.close()
    monkeypatch.setenv(ENV, PASS)
    with pytest.raises(SystemExit, match="protect-keys"):
        central_from_folder(db, keys)                    # says what to do, does not start with new keys
    assert main(["protect-keys", "--keys", str(keys)]) == 0
    assert "distributor, log, master" in capsys.readouterr().out
    assert {"distributor.seed.enc", "log.seed.enc", "master.seed.enc"} <= set(files(keys))
    assert all(f.endswith(".enc") for f in files(keys) if f != "records-sealed")      # no plain key left, whatever keys exist; that one is an empty marker
    c = central_from_folder(db, keys)
    assert c.trust() == trust and seed(keys, "master") == master
    c.db.conn.close()
    assert main(["protect-keys", "--keys", str(keys)]) == 0          # nothing left to do


def test_protect_keys_removes_nothing_when_the_encrypted_file_differs(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, PASS)
    seed(tmp_path, "log")
    (tmp_path / "log.seed").write_bytes(b"\x07" * 32)
    with pytest.raises(SystemExit, match="different key"):
        main(["protect-keys", "--keys", str(tmp_path)])
    assert files(tmp_path) == ["log.seed", "log.seed.enc"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_key_files_are_owner_only(tmp_path, monkeypatch):
    seed(tmp_path / "k", "plain")
    monkeypatch.setenv(ENV, PASS)
    seed(tmp_path / "k", "enc")
    assert {oct(os.stat(p).st_mode & 0o777) for p in (tmp_path / "k").iterdir()} == {"0o600"}
