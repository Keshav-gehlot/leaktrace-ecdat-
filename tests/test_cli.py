import json
import threading

import pytest

from leaktrace.agent import _http
from leaktrace.central import Central, make_server
from leaktrace.cli import main, verify
from leaktrace.pqcore import MLDSASigner

ADMIN = "admin-token-for-cli-tests"
DIST, LOGK = MLDSASigner(seed=b"d" * 32), MLDSASigner(seed=b"l" * 32)


def serve(tmp_path, name="c.db", dist=DIST):
    c = Central(tmp_path / name, distributor=dist, log_signer=LOGK, master_key=bytes(32))
    c.set_policy({"organisation": "Example Org", "contact": "privacy@example.org"})
    srv = make_server(c, ADMIN, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture
def flow(tmp_path, monkeypatch):
    """Server with Alice (finance), a finance document, one witness, one release, a witnessed head."""
    monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", ADMIN)
    monkeypatch.chdir(tmp_path)
    srv, url = serve(tmp_path)
    alice = _http(url, ADMIN, "POST", "/accounts", {"name": "Alice", "role": "finance"})["account_id"]
    _http(url, ADMIN, "POST", "/documents", {"doc_id": "DOC-A", "title": "Q4", "text": "budget " * 50, "roles": ["finance"]})
    assert main(["release", "--server", url, "--doc", "DOC-A", "--account", str(alice), "--out", "receipt.json"]) == 0
    assert main(["cosign", "--server", url, "--keys", "wkeys", "--name", "w1", "--register"]) == 0
    assert main(["trust", "--server", url, "--out", "trust.json"]) == 0
    index = json.loads((tmp_path / "receipt.json").read_text())["log_index"]
    assert main(["request", "--server", url, "--index", str(index), "--out", "request.json"]) == 0
    yield url, alice, tmp_path
    srv.shutdown()


def load(tmp_path, name):
    return json.loads((tmp_path / name).read_text())


def test_release_cosign_request_verify_end_to_end(flow, capsys):
    _, _, tmp = flow
    assert main(["verify", "--trust", "trust.json", "--request", "request.json", "--k", "1"]) == 0
    assert "VALID" in capsys.readouterr().out
    assert load(tmp, "request.json")["receipt"] == load(tmp, "receipt.json")


def test_verify_refuses_a_head_with_too_few_witnesses(flow):
    _, _, tmp = flow
    assert verify(load(tmp, "trust.json"), load(tmp, "request.json"), 2) == "tree head is not witnessed by a quorum"
    assert verify(load(tmp, "trust.json"), load(tmp, "request.json"), 0) == "k must be at least 1"


def test_verify_refuses_edited_evidence(flow):
    _, _, tmp = flow
    trust = load(tmp, "trust.json")
    req = load(tmp, "request.json")
    req["receipt"]["document_id"] = "DOC-B"                       # receipt moved to another document
    assert verify(trust, req, 1) == "receipt signature does not verify"
    req = load(tmp, "request.json")
    req["sth"]["root"] = "00" * 48                                # head rewritten
    assert verify(trust, req, 1) == "tree head is not witnessed by a quorum"
    req = load(tmp, "request.json")
    req["inclusion_proof"] = ["00" * 48] * len(req["inclusion_proof"]) or ["00" * 48]
    assert verify(trust, req, 1) == "receipt is not included in the witnessed tree"
    req = load(tmp, "request.json")
    del req["sth"]
    assert verify(trust, req, 1).startswith("malformed request file")


def test_verify_refuses_keys_from_another_server(flow, tmp_path):
    _, _, tmp = flow
    srv, other = serve(tmp_path, "other.db", dist=MLDSASigner(seed=b"x" * 32))
    try:
        foreign = _http(other, "", "GET", "/trust")
    finally:
        srv.shutdown()
    foreign["witnesses"] = load(tmp, "trust.json")["witnesses"]
    assert verify(foreign, load(tmp, "request.json"), 1) == "receipt signature does not verify"


def test_trust_refuses_to_replace_pinned_keys_that_changed(flow, capsys):
    url, _, tmp = flow
    assert main(["trust", "--server", url, "--out", "trust.json"]) == 0      # same keys: fine
    pinned = load(tmp, "trust.json")
    pinned["log"]["public_key"] = "00" * 32
    (tmp / "trust.json").write_text(json.dumps(pinned))
    assert main(["trust", "--server", url, "--out", "trust.json"]) == 1
    assert "REFUSED" in capsys.readouterr().err
    assert load(tmp, "trust.json") == pinned                                    # not overwritten


def test_witness_state_persists_and_an_edited_state_is_refused(flow, capsys):
    url, _, tmp = flow
    _http(url, ADMIN, "POST", "/accounts", {"name": "Bob"})                     # log grows
    assert main(["cosign", "--server", url, "--keys", "wkeys", "--name", "w1"]) == 0   # consistency proof from saved head
    state = tmp / "wkeys" / "w1.state.json"
    saved = json.loads(state.read_text())
    saved["latest"]["root"] = "ff" * 48                                          # edited state is not trusted
    state.write_text(json.dumps(saved))
    assert main(["cosign", "--server", url, "--keys", "wkeys", "--name", "w1"]) == 1
    assert "REFUSED" in capsys.readouterr().err


def test_open_is_role_checked_and_returns_file_and_receipt(flow, monkeypatch, capsys):
    url, alice, tmp = flow
    bob = _http(url, ADMIN, "POST", "/accounts", {"name": "Bob", "role": "sales"})["account_id"]
    monkeypatch.setenv("LEAKTRACE_TOKEN", _http(url, ADMIN, "POST", f"/accounts/{alice}/token", {})["token"])
    assert main(["open", "--server", url, "--doc", "DOC-A", "--out", "a.txt"]) == 1
    assert "leaktrace notice" in capsys.readouterr().err and not (tmp / "a.txt").exists()
    assert main(["notice", "--server", url, "--answer", "agreed"]) == 0
    assert "Example Org" in capsys.readouterr().out
    assert main(["open", "--server", url, "--doc", "DOC-A", "--out", "a.txt"]) == 0
    assert (tmp / "a.txt").read_text() == "budget " * 50
    assert load(tmp, "a.txt.receipt.json")["document_id"] == "DOC-A"
    monkeypatch.setenv("LEAKTRACE_TOKEN", _http(url, ADMIN, "POST", f"/accounts/{bob}/token", {})["token"])
    assert main(["notice", "--server", url, "--answer", "agreed"]) == 0
    assert main(["open", "--server", url, "--doc", "DOC-A", "--out", "b.txt"]) == 1
    assert "REFUSED by server (403)" in capsys.readouterr().err
    assert not (tmp / "b.txt").exists()


def test_admin_commands_need_the_token_and_reject_a_wrong_one(flow, monkeypatch, capsys):
    url, alice, _ = flow
    monkeypatch.delenv("LEAKTRACE_ADMIN_TOKEN")
    with pytest.raises(SystemExit, match="LEAKTRACE_ADMIN_TOKEN"):
        main(["release", "--server", url, "--doc", "DOC-A", "--account", str(alice)])
    monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", "wrong-token-xxxxxxxx")
    assert main(["request", "--server", url, "--index", "0"]) == 1
    assert "401" in capsys.readouterr().err


def test_plain_http_is_refused_except_localhost(monkeypatch):
    monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", ADMIN)
    with pytest.raises(SystemExit, match="https"):
        main(["request", "--server", "http://example.org", "--index", "0"])


def test_scan_with_no_urls_reports_nothing(flow, capsys):
    url, _, tmp = flow
    (tmp / "urls.txt").write_text("# none yet\n")
    assert main(["scan", "--server", url, "--urls", "urls.txt"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1]) == {"urls": 0, "findings": 0, "not_read": 0}


def test_server_showing_a_second_history_is_caught_and_the_evidence_kept(flow, tmp_path, capsys):
    url, _, tmp = flow
    size = _http(url, "", "GET", "/log")["size"]
    assert main(["cosign", "--server", url, "--keys", "wkeys", "--name", "w1"]) == 0
    srv, other = serve(tmp_path, "fork.db")                      # same log key, different events, same size
    try:
        while (n := _http(other, "", "GET", "/log")["size"]) < size:
            _http(other, ADMIN, "POST", "/accounts", {"name": f"Someone {n}"})
        assert main(["cosign", "--server", other, "--keys", "wkeys", "--name", "w1"]) == 1
    finally:
        srv.shutdown()
    err = capsys.readouterr().err
    assert "two roots signed" in err and "two histories" in err
    (a, b), = json.loads((tmp / "wkeys" / "w1.state.json").read_text())["evidence"]
    assert a["tree_size"] == b["tree_size"] == size and a["root"] != b["root"]


def test_witnesses_compare_their_notes_and_find_a_server_with_two_logs(flow, capsys):
    url, alice, tmp = flow
    (tmp / "shared").mkdir()
    witness = lambda server, name: main(["cosign", "--server", server, "--keys", name, "--name", name, "--register", "--share", "shared", "--compare", "shared"])  # noqa: E731
    assert witness(url, "w2") == 0
    assert main(["release", "--server", url, "--doc", "DOC-A", "--account", str(alice)]) == 0
    assert witness(url, "w3") == 0
    out = capsys.readouterr().out
    assert "w2 (key " in out and "saw the same log" in out and "back" in out
    # the same log key, another log: each witness alone sees nothing wrong
    srv, other = serve(tmp, "other.db")
    try:
        for i in range(12):
            _http(other, ADMIN, "POST", "/accounts", {"name": f"Person {i}"})
        assert witness(other, "w4") == 1
    finally:
        srv.shutdown()
    err = capsys.readouterr().err
    assert "grew out of" in err and "both are kept" in err
