import json
import threading
import urllib.error
import urllib.request

import pytest

from leaktrace.agent import Agent, _http
from leaktrace.central import Central, CentralError, make_server
from leaktrace.leakwatch import Index

from test_leakwatch import synthetic_doc

ADMIN = "admin-token-for-tests-only"
SHA = "ab" * 48


@pytest.fixture
def central(tmp_path):
    return Central(tmp_path / "lt.db", clock=lambda: 1766300000)


def test_everything_about_a_person_is_on_their_timeline(central):
    alice = central.create_account("Alice", "finance")
    bob = central.create_account("Bob")
    central.register_document("DOC-A", "Q4 budget", synthetic_doc(1))
    central.record_release("DOC-A", alice, "s-1")
    central.record_release("DOC-A", bob, "s-2")
    dev, _ = central.enrol_device(alice, "alice-laptop")
    central.device_finding(dev, alice, {"doc_id": "DOC-A", "sha384": SHA, "containment": 0.9,
                                        "seen_at": 1, "path": "/home/alice/Dropbox/x.txt"})
    kinds = [e["kind"] for e in central.timeline(alice)]
    assert kinds == ["account.created", "document.released", "device.enrolled", "finding.device"]
    assert [e["kind"] for e in central.timeline(bob)] == ["account.created", "document.released"]


def test_every_event_is_in_the_log_and_survives_restart(tmp_path):
    c = Central(tmp_path / "lt.db")
    a = c.create_account("Alice")
    c.register_document("DOC-A", "t", synthetic_doc(1))
    c.record_release("DOC-A", a, "s")
    size, root = c.log.size, c.log.root()
    assert size == 3
    again = Central(tmp_path / "lt.db")
    assert (again.log.size, again.log.root()) == (size, root)


def test_edited_or_deleted_rows_break_the_log(tmp_path):
    c = Central(tmp_path / "lt.db")
    a = c.create_account("Alice")
    c.create_account("Bob")
    assert c.verify_log()
    c.db.execute("UPDATE events SET entry = ? WHERE idx = 0", (b"forged",))
    assert not c.verify_log()
    c2 = Central(tmp_path / "lt2.db")
    c2.create_account("A")
    c2.create_account("B")
    c2.db.execute("DELETE FROM events WHERE idx = 0")
    assert not c2.verify_log()
    assert a == 1


def test_failed_operation_leaves_no_trace(central):
    a = central.create_account("Alice")
    size = central.log.size
    with pytest.raises(CentralError):
        central.record_release("NO-SUCH-DOC", a, "s")
    with pytest.raises(CentralError):
        central.create_account("Alice")
    assert central.log.size == size and central.verify_log()


def test_bad_findings_are_refused(central):
    central.register_document("DOC-A", "t", synthetic_doc(1))
    for f in [{"doc_id": "DOC-A", "sha384": "short", "containment": 0.9, "seen_at": 1},
              {"doc_id": "DOC-A", "sha384": SHA, "containment": 7, "seen_at": 1},
              {"doc_id": "NOPE", "sha384": SHA, "containment": 0.9, "seen_at": 1},
              {"doc_id": "DOC-A"}]:
        with pytest.raises(CentralError):
            central.public_finding(f)


def test_device_tokens_are_stored_hashed_and_can_be_revoked(central):
    a = central.create_account("Alice")
    dev, token = central.enrol_device(a, "laptop")
    assert central.device_for_token(token) == (dev, a)
    stored = central.db.execute("SELECT token_hash FROM devices").fetchone()[0]
    assert token not in stored
    central.revoke_device(dev)
    assert central.device_for_token(token) is None


@pytest.fixture
def server(central):
    srv = make_server(central, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def call(url, path, token="", method="GET", body=None):
    req = urllib.request.Request(url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_admin_routes_need_the_admin_token(server):
    assert call(server, "/accounts", "wrong", "POST", {"name": "X"})[0] == 401
    assert call(server, "/accounts/1/timeline")[0] == 401
    assert call(server, "/accounts", ADMIN, "POST", {"name": "X"}) == (200, {"account_id": 1})


def test_device_token_cannot_use_admin_routes(server):
    _, a = call(server, "/accounts", ADMIN, "POST", {"name": "Alice"})
    _, d = call(server, "/devices", ADMIN, "POST", {"account_id": a["account_id"], "label": "laptop"})
    assert call(server, "/accounts", d["token"], "POST", {"name": "Eve"})[0] == 401
    assert call(server, "/prints", "not-a-token")[0] == 401


def test_agent_syncs_findings_to_the_person_account(server, tmp_path):
    _, a = call(server, "/accounts", ADMIN, "POST", {"name": "Alice"})
    call(server, "/documents", ADMIN, "POST", {"doc_id": "DOC-A", "title": "Q4", "text": synthetic_doc(1)})
    _, d = call(server, "/devices", ADMIN, "POST", {"account_id": a["account_id"], "label": "laptop"})
    tok = d["token"]
    prints = _http(server, tok, "GET", "/prints")
    assert synthetic_doc(1)[:20] not in json.dumps(prints)
    root = tmp_path / "OneDrive"
    root.mkdir()
    (root / "copy.txt").write_text(synthetic_doc(1))
    agent = Agent(Index.load(prints), tmp_path / "queue.jsonl", [root], power=lambda: False, sleep=lambda s: None,
                  upload=lambda rec: "log_index" in _http(server, tok, "POST", "/findings", rec))
    assert agent.scan_once()["findings"] == 1
    assert not agent.outbox.exists()
    _, tl = call(server, f"/accounts/{a['account_id']}/timeline", ADMIN)
    assert tl[-1]["kind"] == "finding.device" and tl[-1]["device_id"] == d["device_id"]


def test_agent_queues_findings_while_offline_and_sends_later(tmp_path):
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    root = tmp_path / "w"
    root.mkdir()
    (root / "c.txt").write_text(synthetic_doc(1))
    sent, online = [], [False]

    def upload(rec):
        if not online[0]:
            raise OSError("offline")
        sent.append(rec)
        return True
    agent = Agent(ix, tmp_path / "q.jsonl", [root], power=lambda: False, sleep=lambda s: None, upload=upload)
    agent.scan_once()
    assert agent.outbox.exists() and sent == []
    online[0] = True
    agent.scan_once()
    assert len(sent) == 1 and not agent.outbox.exists()


def test_short_admin_token_is_refused(central):
    with pytest.raises(CentralError):
        make_server(central, "short")
