import base64
import json
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid

import pytest

from leaktrace import testmark
from leaktrace.agent import Agent, _http
from leaktrace.central import Central, CentralError, cosign_remote, make_server
from leaktrace.gate import KeyReleaseGate
from leaktrace.leakwatch import Index
from leaktrace.webwatch import Reply, Visitor, scan_to_server
from leaktrace.pqcore import MLDSASigner
from leaktrace.receipts import key_id
from leaktrace.witness import Witness

from test_leakwatch import synthetic_doc

ADMIN = "admin-token-for-tests-only"
POLICY = {"organisation": "Example Org", "contact": "privacy@example.org"}
SHA = "ab" * 48
DIST, LOGK = MLDSASigner(seed=b"d" * 32), MLDSASigner(seed=b"l" * 32)
W1, W2 = MLDSASigner(seed=b"1" * 32), MLDSASigner(seed=b"2" * 32)
MARK = b"test-only-mark-key"
PG = os.environ.get("LEAKTRACE_TEST_PG")  # e.g. postgresql://postgres@localhost/postgres


def _pg_db():
    """A fresh schema per test, so tests never see each other's rows."""
    import psycopg
    schema = "t" + uuid.uuid4().hex[:12]
    with psycopg.connect(PG, autocommit=True) as c:
        c.execute(f"CREATE SCHEMA {schema}")
    return f"{PG}{'&' if '?' in PG else '?'}options=-csearch_path%3D{schema}"


@pytest.fixture(params=["sqlite"] + (["postgres"] if PG else []))
def dbpath(request, tmp_path):
    return str(tmp_path / "lt.db") if request.param == "sqlite" else _pg_db()


def open_central(path):
    return Central(path, clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, testmark_key=MARK)


@pytest.fixture
def central(dbpath):
    return open_central(dbpath)


def test_a_second_that_ends_while_an_entry_is_written_does_no_harm(dbpath):
    """A clock that has moved on at every look, as a real one does now and then."""
    import itertools
    ticks = itertools.count(1_800_000_000)
    c = Central(dbpath, clock=lambda: next(ticks), distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    asha = c.create_account("Asha", "finance")
    c.register_document("PLAN", "Plan", synthetic_doc(1), ["finance"])
    c.record_release("PLAN", asha, "s")
    c.reported_copy(asha, synthetic_doc(1).encode(), "a forum")
    assert c.log.size >= 4 and c.verify_log()


def test_times_from_before_are_corrected_once_and_openly(dbpath):
    c = Central(dbpath, distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    for n in ("Asha", "Ben", "Chitra"):
        c.create_account(n)
    c.db.q("UPDATE events SET at=at+1 WHERE idx=1")             # what the old fault left behind
    c.db.q("DELETE FROM settings WHERE name='entry_times'")
    root = c.log.root()
    assert not c.verify_log()
    c = Central(dbpath, distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    assert c.verify_log() and c.log.size == 4 and c._load_log().root(3) == root
    [(detail,)] = c.db.q("SELECT detail FROM events WHERE kind='log.times_corrected'")
    assert json.loads(detail) == {"entries": [1]}
    c.db.q("UPDATE events SET at=at+1 WHERE idx=2")             # from now on this is a change like any other
    c = Central(dbpath, distributor=DIST, log_signer=LOGK, master_key=bytes(32))
    assert not c.verify_log() and c.log.size == 4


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
    assert kinds == ["account.created", "document.released", "release.person", "device.enrolled", "finding.device"]
    assert [e["kind"] for e in central.timeline(bob)] == ["account.created", "document.released", "release.person"]


def test_every_event_is_in_the_log_and_survives_restart(dbpath):
    c = open_central(dbpath)
    a = c.create_account("Alice")
    c.register_document("DOC-A", "t", synthetic_doc(1))
    c.record_release("DOC-A", a, "s")
    size, root = c.log.size, c.log.root()
    assert size == 4                    # the account, the document, the receipt and whom it went to
    again = open_central(dbpath)
    assert (again.log.size, again.log.root()) == (size, root)


def test_edited_row_breaks_the_log(central):
    central.create_account("Alice")
    central.create_account("Bob")
    assert central.verify_log()
    central.db.q("UPDATE events SET entry = ? WHERE idx = 0", (b"forged",))
    assert not central.verify_log()


def test_deleted_row_breaks_the_log(central):
    central.create_account("Alice")
    central.create_account("Bob")
    central.db.q("DELETE FROM events WHERE idx = 0")
    assert not central.verify_log()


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
    stored = central.db.q("SELECT token_hash FROM devices")[0][0]
    assert token not in stored
    central.revoke_device(dev)
    assert central.device_for_token(token) is None


@pytest.fixture
def server(central):
    central.set_policy(POLICY)
    srv = make_server(central, ADMIN, k=2)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_a_document_whose_id_has_a_space_or_a_slash_opens_over_http(server, central):
    central.master_key = b"m" * 32
    central.records.accept(first=True)
    a = central.create_account("Alice", "finance")
    t = central.issue_user_token(a)
    agree(server, t)
    central.register_document("Plan 2027/b ü", "Plan", "the text", roles=["finance"])
    code, got = call(server, "/files/" + urllib.parse.quote("Plan 2027/b ü", safe=""), t)
    assert code == 200 and base64.b64decode(got["content_b64"]).endswith(b"text") and got["receipt"]["document_id"] == "Plan 2027/b ü"
    for sly in ("..%2F..%2Fcentral.py", "%2e%2e/central.py", "web/..%2f..%2fcentral.py"):
        assert call(server, "/" + sly, t)[0] in (401, 403, 404)


def agree(url, *tokens):
    """What a person does in the pop-up: read the notice, agree to that version."""
    for t in tokens:
        version = call(url, "/notice", t)[1]["version"]
        assert call(url, "/notice/answer", t, "POST", {"version": version, "answer": "agreed"})[0] == 200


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
    assert call(server, "/accounts", d["token"], "POST", {"name": "Eve"})[0] == 403      # no answer to the notice yet
    agree(server, d["token"])
    assert call(server, "/accounts", d["token"], "POST", {"name": "Eve"})[0] == 401
    assert call(server, "/prints", "not-a-token")[0] == 401


def test_agent_syncs_findings_to_the_person_account(server, tmp_path):
    _, a = call(server, "/accounts", ADMIN, "POST", {"name": "Alice"})
    call(server, "/documents", ADMIN, "POST", {"doc_id": "DOC-A", "title": "Q4", "text": synthetic_doc(1)})
    _, d = call(server, "/devices", ADMIN, "POST", {"account_id": a["account_id"], "label": "laptop"})
    tok = d["token"]
    agree(server, tok)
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


def test_devices_get_table_pairs_only_for_documents_their_person_may_have(server):
    rows = "\n".join(f"employee {i},{40000 + 137 * i},department {i % 5}" for i in range(30))
    for doc, roles in (("PAY", ["finance"]), ("GIVEN", [])):
        call(server, "/documents", ADMIN, "POST", {"doc_id": doc, "title": doc, "text": rows, "roles": roles})
    fine = {}
    for name, role in (("Alice", "finance"), ("Bob", "sales")):
        _, a = call(server, "/accounts", ADMIN, "POST", {"name": name, "role": role})
        _, d = call(server, "/devices", ADMIN, "POST", {"account_id": a["account_id"], "label": "laptop"})
        if name == "Bob":
            call(server, "/releases", ADMIN, "POST", {"doc_id": "GIVEN", "account_id": a["account_id"], "session_id": "s"})
        agree(server, d["token"])
        prints = _http(server, d["token"], "GET", "/prints")
        assert all(any(p >= 0 for p in x) for x in prints.values())          # the text of each is still recognised
        fine[name] = {doc for doc, x in prints.items() if any(p < 0 for p in x)}
    assert fine == {"Alice": {"PAY"}, "Bob": {"GIVEN"}}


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


def test_release_is_a_signed_receipt_in_the_central_log(central):
    a = central.create_account("Alice")
    central.register_document("DOC-A", "t", synthetic_doc(1))
    r = central.record_release("DOC-A", a, "s-1")
    assert central.log.leaf_hash(r.entry()) == central.log.leaf_hash(
        bytes(central.db.q("SELECT entry FROM events WHERE idx=?", (r.log_index,))[0][0]))
    assert central.timeline(a)[-2]["detail"]["receipt"]["log_index"] == r.log_index
    assert central.timeline(a)[-1]["detail"] == {"release": r.log_index} and central.went_to(r.log_index) == a
    assert central.verify_log()


def test_cosignature_from_unregistered_witness_is_refused(central):
    central.create_account("Alice")
    sth = central.head()
    with pytest.raises(CentralError):
        central.add_cosignature(sth.tree_size, Witness(W1, LOGK.public_key()).cosign(sth))


def test_full_flow_receipt_witnesses_gate_over_http(server, central):
    def http(m, p, b):
        return _http(server, ADMIN, m, p, b)
    for w, label in [(W1, "w1"), (W2, "w2")]:
        http("POST", "/witnesses", {"alg": w.alg, "public_key": w.public_key().hex(), "label": label})
    a = http("POST", "/accounts", {"name": "Alice"})["account_id"]
    http("POST", "/documents", {"doc_id": "DOC-A", "title": "Q4", "text": synthetic_doc(1)})
    rel = http("POST", "/releases", {"doc_id": "DOC-A", "account_id": a, "session_id": "s-1"})
    w1, w2 = Witness(W1, LOGK.public_key()), Witness(W2, LOGK.public_key())
    cosign_remote(server, w1, http)
    assert call(server, f"/releases/{rel['log_index']}/request", ADMIN)[0] == 400  # only 1 of k=2 so far
    cosign_remote(server, w2, http)
    req = central.release_request(rel["log_index"], 2)
    gate = KeyReleaseGate(DIST.public_key(), LOGK.public_key(),
                          {key_id(w.alg, w.public_key()): (w.alg, w.public_key()) for w in (W1, W2)}, 2,
                          {b"DOC-A": b"k" * 32})
    assert gate.release(req) == b"k" * 32
    # the log grows; witnesses cosign the new head only with a consistency proof from their last one
    http("POST", "/accounts", {"name": "Bob"})
    assert cosign_remote(server, w1, http) == {"accepted": True}


def test_witness_refuses_a_rewritten_log(server, central):
    def http(m, p, b):
        return _http(server, ADMIN, m, p, b)
    http("POST", "/witnesses", {"alg": W1.alg, "public_key": W1.public_key().hex(), "label": "w1"})
    http("POST", "/accounts", {"name": "Alice"})
    w1 = Witness(W1, LOGK.public_key())
    cosign_remote(server, w1, http)
    central.db.q("UPDATE events SET entry = ? WHERE idx = 0", (b"rewritten",))
    central.log = central._load_log()
    http("POST", "/accounts", {"name": "Bob"})
    with pytest.raises(Exception):
        cosign_remote(server, w1, http)


def test_public_scan_posts_findings_to_the_server(server):
    def http(m, p, b):
        return _http(server, ADMIN, m, p, b)
    http("POST", "/documents", {"doc_id": "DOC-A", "title": "Q4", "text": synthetic_doc(1)})
    pages = {"https://paste.example/1": synthetic_doc(1), "https://paste.example/2": synthetic_doc(9)}
    web = Visitor(lambda url, headers: Reply(200, pages[url].encode()) if url in pages else Reply(404), gap=0)
    sent, _ = scan_to_server(list(pages), web, http, 1766300000)
    assert [f["source"] for f in sent] == ["https://paste.example/1"]
    assert call(server, "/log")[1]["size"] == 3  # policy set + document registered + one public finding


def test_testmark_names_the_recipient_of_a_leaked_copy(central):
    a, b = central.create_account("Alice"), central.create_account("Bob")
    central.register_document("DOC-A", "t", synthetic_doc(1))
    _, ca = central.release_copy("DOC-A", a, "s-a", synthetic_doc(1))
    _, cb = central.release_copy("DOC-A", b, "s-b", synthetic_doc(1))
    assert ca != cb and testmark.ZERO in ca
    leaked = " ".join(cb.split(" ")[100:160])          # an excerpt of Bob's copy
    assert central.identify("DOC-A", leaked) == [b]
    assert central.timeline(b)[-1]["kind"] == "finding.identified"
    assert "test-only" in central.timeline(b)[-1]["detail"]["method"]
    assert central.identify("DOC-A", synthetic_doc(1)) == []   # unmarked text names nobody


def test_testmark_is_lost_when_invisible_characters_are_stripped(central):
    a = central.create_account("Alice")
    central.register_document("DOC-A", "t", synthetic_doc(1))
    _, copy = central.release_copy("DOC-A", a, "s", synthetic_doc(1))
    stripped = "".join(c for c in copy if c not in (testmark.ZERO, testmark.ONE, testmark.START, testmark.END))
    assert central.identify("DOC-A", stripped) == []


def test_testmark_does_not_affect_matching(central):
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    marked = testmark.embed(synthetic_doc(1), MARK, "DOC-A", 1)
    assert ix.match(marked)[0].containment == 1.0


# --- role-based file sharing ------------------------------------------------------
@pytest.fixture
def sharing(dbpath):
    c = Central(dbpath, clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, testmark_key=MARK,
                master_key=b"m" * 32)
    alice, bob = c.create_account("Alice", "finance"), c.create_account("Bob", "sales")
    c.register_document("DOC-A", "Q4 budget", synthetic_doc(1), roles=["finance"])
    c.register_document("DOC-B", "Price list", synthetic_doc(2), roles=["finance", "sales"])
    return c, alice, bob


def test_people_see_only_the_files_their_role_allows(sharing):
    c, alice, bob = sharing
    assert [f["doc_id"] for f in c.files_for(alice)] == ["DOC-A", "DOC-B"]
    assert [f["doc_id"] for f in c.files_for(bob)] == ["DOC-B"]


def test_opening_an_allowed_file_is_a_signed_logged_release(sharing):
    c, alice, _ = sharing
    r, name, content = c.fetch_file(alice, "DOC-A", "s-1")
    assert name == "DOC-A.txt"
    assert Index.load(c.prints()).match(content.decode())[0].doc_id == "DOC-A"
    assert testmark.identify(content.decode(), MARK, "DOC-A", [alice]) == [alice]
    assert c.timeline(alice)[-2]["kind"] == "document.released"
    assert c.timeline(alice)[-2]["log_index"] == r.log_index and c.verify_log()


def test_refused_access_is_refused_and_logged(sharing):
    c, _, bob = sharing
    with pytest.raises(PermissionError):
        c.fetch_file(bob, "DOC-A", "s-2")
    assert c.timeline(bob)[-1]["kind"] == "access.denied"
    assert "document.released" not in [e["kind"] for e in c.timeline(bob)]


def test_role_changes_take_effect_and_are_logged(sharing):
    c, _, bob = sharing
    c.set_account_role(bob, "finance")
    assert [f["doc_id"] for f in c.files_for(bob)] == ["DOC-A", "DOC-B"]
    c.set_roles("DOC-A", ["board"])
    assert [f["doc_id"] for f in c.files_for(bob)] == ["DOC-B"]
    assert [e["kind"] for e in c.timeline(bob)][-1] == "account.role"


def test_account_without_a_role_opens_nothing(sharing):
    c, *_ = sharing
    nobody = c.create_account("Nobody")
    c.set_roles("DOC-B", ["finance", "sales", ""])
    assert c.files_for(nobody) == []
    with pytest.raises(PermissionError):
        c.fetch_file(nobody, "DOC-B", "s")


def test_files_are_encrypted_at_rest(sharing):
    c, *_ = sharing
    stored = b"".join(bytes(x) for row in c.db.q("SELECT wrapped_key, ciphertext FROM files") for x in row)
    assert synthetic_doc(1)[:30].encode() not in stored


def test_binary_file_is_shared_but_not_fingerprinted(sharing):
    c, alice, _ = sharing
    blob = bytes(range(256)) * 4
    c.register_document("DOC-PDF", "Scan", content=blob, filename="scan.pdf", roles=["finance"])
    _, name, content = c.fetch_file(alice, "DOC-PDF", "s")
    assert (name, content) == ("scan.pdf", blob)
    assert c.prints()["DOC-PDF"] == []


def test_sharing_over_http_with_person_tokens(dbpath):
    import base64
    c = Central(dbpath, clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    srv = make_server(c, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        a = call(url, "/accounts", ADMIN, "POST", {"name": "Alice", "role": "finance"})[1]["account_id"]
        b = call(url, "/accounts", ADMIN, "POST", {"name": "Bob", "role": "sales"})[1]["account_id"]
        call(url, "/documents", ADMIN, "POST", {"doc_id": "DOC-A", "title": "Q4", "text": synthetic_doc(1),
                                                "roles": ["finance"]})
        ta = call(url, f"/accounts/{a}/token", ADMIN, "POST", {})[1]["token"]
        tb = call(url, f"/accounts/{b}/token", ADMIN, "POST", {})[1]["token"]
        agree(url, ta, tb)
        assert [f["doc_id"] for f in call(url, "/files", ta)[1]] == ["DOC-A"]
        code, got = call(url, "/files/DOC-A", ta)
        assert code == 200 and base64.b64decode(got["content_b64"]).decode() == synthetic_doc(1)
        assert call(url, "/files/DOC-A", tb)[0] == 403
        assert call(url, "/accounts", ta, "POST", {"name": "Eve"})[0] == 401   # a person token is not admin
        call(url, f"/accounts/{a}/revoke", ADMIN, "POST", {})
        assert call(url, "/files", ta)[0] == 401
    finally:
        srv.shutdown()


# --- SOC side ------------------------------------------------------------------------
def test_soc_sees_alerts_and_every_lookup_is_logged(sharing):
    c, alice, bob = sharing
    soc = c.create_account("Sam", "soc")
    with pytest.raises(PermissionError):
        c.fetch_file(bob, "DOC-A", "s")
    dev, _ = c.enrol_device(alice, "laptop")
    c.device_finding(dev, alice, {"doc_id": "DOC-A", "sha384": SHA, "containment": 0.9, "seen_at": 1})
    alerts = c.soc_alerts(soc)
    assert [(a["kind"], a["name"]) for a in alerts] == [("access.denied", "Bob"), ("finding.device", "Alice")]
    assert c.soc_alerts(soc, since=alerts[-1]["log_index"]) == []
    c.soc_timeline(soc, alice)
    views = [e["detail"] for e in c.timeline(soc) if e["kind"] == "soc.viewed"]
    assert views == [{"what": "alerts", "target": -1}, {"what": "alerts", "target": alerts[-1]["log_index"]},
                     {"what": "timeline", "target": alice}]
    assert c.soc_integrity(soc)["log_ok"]


def test_soc_routes_are_soc_only_and_soc_cannot_administer(dbpath):
    c = Central(dbpath, clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    srv = make_server(c, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        sam = call(url, "/accounts", ADMIN, "POST", {"name": "Sam", "role": "soc"})[1]["account_id"]
        ann = call(url, "/accounts", ADMIN, "POST", {"name": "Ann", "role": "finance"})[1]["account_id"]
        ts = call(url, f"/accounts/{sam}/token", ADMIN, "POST", {})[1]["token"]
        ta = call(url, f"/accounts/{ann}/token", ADMIN, "POST", {})[1]["token"]
        agree(url, ts, ta)
        assert call(url, "/soc/alerts", ts)[0] == 200
        assert call(url, f"/soc/accounts/{ann}/timeline", ts)[0] == 200
        assert call(url, "/soc/integrity", ts)[1]["log_ok"] is True
        assert call(url, "/soc/alerts", ta)[0] == 403                       # ordinary user
        assert call(url, "/soc/alerts", ADMIN)[0] == 403                    # admin key is not a SOC key
        assert call(url, "/accounts", ts, "POST", {"name": "Eve"})[0] == 401  # SOC cannot administer
        assert call(url, f"/accounts/{ann}/role", ts, "POST", {"role": "soc"})[0] == 401
    finally:
        srv.shutdown()


@pytest.mark.parametrize("table", ["witnesses", "heads", "releases"])
def test_database_with_old_sha256_key_ids_is_refused_with_a_reason(tmp_path, table):
    path = str(tmp_path / "old.db")
    c = open_central(path)
    a = c.create_account("Alice")
    c.register_document("DOC-A", "t", synthetic_doc(1))
    c.record_release("DOC-A", a, "s")
    c.add_witness(W1.alg, W1.public_key(), "w1")
    c.head()
    short = "11" * 32   # a 32-byte (SHA-256) key ID, as stored before 21 Dec 2026
    if table == "witnesses":
        c.db.q("UPDATE witnesses SET key_id=?", (short,))
    elif table == "heads":
        (sth,), = c.db.q("SELECT sth FROM heads")
        c.db.q("UPDATE heads SET sth=?", (json.dumps({**json.loads(sth), "key_id": short}),))
    else:
        (idx, d), = c.db.q("SELECT idx, detail FROM events WHERE kind='document.released'")
        d = json.loads(d)
        c.db.q("UPDATE events SET detail=? WHERE idx=?", (json.dumps({**d, "receipt": {**d["receipt"], "key_id": short}}), idx))
    with pytest.raises(CentralError, match="SHA-384"):
        open_central(path)


def test_many_requests_at_once(dbpath):
    """Requests share one database connection: none may disturb another or read half a transaction."""
    from concurrent.futures import ThreadPoolExecutor
    central = open_central(dbpath)
    central.set_policy(POLICY)
    one = central.create_account("One", "finance")
    token = central.issue_user_token(one)
    central.answer_notice(one, None, central.notice(one, None)["version"], "agreed")
    central.register_document("D", "Title", "some words to be read", ["finance"])
    srv = make_server(central, ADMIN, port=0, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    asks = [ask for i in range(12) for ask in (("/log", None, "GET", None), ("/files", token, "GET", None), ("/forensics/records", ADMIN, "GET", None), ("/accounts", ADMIN, "POST", {"name": f"N{i}", "role": "sales"}),
            ("/forensics/state", ADMIN, "GET", None), ("/log/head", None, "GET", None))]
    try:
        with ThreadPoolExecutor(12) as pool:
            got = list(pool.map(lambda a: call(url, *a), asks))
    finally:
        srv.shutdown()
        srv.server_close()
    assert [g[0] for g in got] == [200] * len(asks)
    assert all(not r["missing"] and not r["holes"] for a, (_, r) in zip(asks, got) if a[0] == "/forensics/records")
    assert len(central.db.q("SELECT id FROM accounts")) == 13 and central.verify_log()
    central.db.conn.close()                                 # the database file is gone from under the server
    if not central.db.pg:
        srv = make_server(central, ADMIN, port=0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            status, said = call(f"http://127.0.0.1:{srv.server_address[1]}", "/documents", ADMIN, "GET", None)
        finally:
            srv.shutdown()
            srv.server_close()
        assert status == 500 and "fault" in said["error"]
