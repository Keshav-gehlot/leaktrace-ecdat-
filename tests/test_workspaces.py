"""The forensic workspaces: every state shown is the result of a check on real records, never a guess."""

import json
import threading
import time

import pytest

from leaktrace import evidence, workspaces
from leaktrace.central import Central, cosig_from, cosign_remote, enrol_message, make_server, sth_json
from leaktrace.pqcore import Recipient, SLHDSASigner
from leaktrace.receipts import acknowledge, key_id
from leaktrace.witness import Witness

from test_central import ADMIN, DIST, LOGK, MARK, POLICY, SHA, W1, W2, call, dbpath  # noqa: F401  (dbpath is a fixture)
from test_leakwatch import synthetic_doc


def witness(c, *signers):
    """The witnesses look at the log and sign its head, each through the same steps as over the network."""
    def http(method, path, body):
        if path == "/log/head":
            return {"sth": sth_json(c.head()), "cosignatures": []}
        if path.startswith("/log/consistency"):
            a, b = (int(x.split("=")[1]) for x in path.split("?")[1].split("&"))
            return {"proof": [p.hex() for p in c.log.consistency_proof(a, b)]}
        c.add_cosignature(body["tree_size"], cosig_from(body["cosignature"]))
        return {}
    for s in signers:
        cosign_remote("", s, http)


@pytest.fixture
def lab(dbpath):
    c = Central(dbpath, clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, testmark_key=MARK, master_key=b"m" * 32,
                renewer=SLHDSASigner(seeds=(b"a" * 32, b"b" * 32, b"c" * 32)))
    c.set_policy(POLICY)
    c.alice, c.bob = c.create_account("Alice", "finance"), c.create_account("Bob", "sales")
    c.register_document("DOC-A", "Budget", synthetic_doc(1), ["finance"])
    c.register_document("DOC-B", "Plan", synthetic_doc(2), ["sales"])
    c.first = c.record_release("DOC-A", c.alice, "s-1").log_index
    c.add_witness(W1.alg, W1.public_key(), "Library")
    c.add_witness(W2.alg, W2.public_key(), "Court")
    c.seen = [Witness(w, LOGK.public_key()) for w in (W1, W2)]
    return c


def states(c, k=2):
    return {r["id"]: r["state"] for r in workspaces.records(c, k)["records"]}


def test_recorded_is_not_verified_until_enough_witnesses_signed(lab):
    assert set(states(lab).values()) == {"pending"}
    witness(lab, lab.seen[0])
    assert set(states(lab).values()) == {"pending"}
    witness(lab, lab.seen[1])
    out = workspaces.records(lab, 2)
    assert {r["state"] for r in out["records"]} == {"verified"} and out["covered"] == out["size"] == lab.log.size
    assert [(h["id"], h["state"], h["witnesses"]) for h in out["heads"]] == [(lab.log.size, "verified", ["Court", "Library"])]
    later = lab.record_release("DOC-B", lab.bob, "s-2").log_index
    assert states(lab)[later] == "pending" and states(lab)[lab.first] == "verified"


def test_a_changed_record_is_found_and_the_others_are_not_blamed(lab):
    witness(lab, *lab.seen)
    lab.db.q("UPDATE events SET at=at-86400 WHERE idx=?", (lab.first - 1,))
    got = states(lab)
    assert got.pop(lab.first - 1) == "failed" and set(got.values()) == {"verified"}
    done = workspaces.check(lab, 2)
    assert not done["ok"] and [f["id"] for f in done["failed"]] == [lab.first - 1]
    assert [r["check"] for r in done["results"] if not r["ok"]] == ["Every stored record gives its log entry"]


def test_a_record_rewritten_together_with_its_entry_is_caught_by_the_signed_heads(lab):
    witness(lab, *lab.seen)
    size = lab.log.size
    lab.create_account("Carol")
    witness(lab, *lab.seen)
    lab.create_account("Dan")
    row = lab.db.q("SELECT at, kind, account_id, device_id, doc_id, detail, salt FROM events WHERE idx=?", (size,))[0]
    detail = json.loads(row[5]) | {"name": "Somebody"}
    lab.db.q("UPDATE events SET detail=?, entry=? WHERE idx=?", (json.dumps(detail), lab._entry(bytes(row[6]), row[1], row[0], *row[2:5], detail), size))
    c = lab
    c.log = c._load_log()                          # as after a restart: memory knows nothing of the old entry
    got = states(c)
    assert got[size] == "failed" and got[size + 1] == "pending" and got[size - 1] == "verified"
    c.head()                                       # the server signs the changed log, no witness does
    assert states(c)[size] == "failed"
    done = workspaces.check(c, 2)
    assert "The log gives every root that was signed" in [r["check"] for r in done["results"] if not r["ok"]]
    assert [h["fits"] for h in workspaces.audit(c, 2)["heads"]] == [True, False, True]
    assert [h["follows"] for h in workspaces.audit(c, 2)["heads"]] == [None, False, False]


def test_a_missing_record_is_named_and_nothing_after_it_counts_as_verified(lab):
    witness(lab, *lab.seen)
    lab.db.q("DELETE FROM events WHERE idx=2")
    out = workspaces.records(lab, 2)
    assert out["missing"] == [2] and {r["state"] for r in out["records"] if r["id"] > 2} == {"pending"}
    assert "is missing" in out["heads"][0]["why"] and out["heads"][0]["state"] == "failed"
    done = workspaces.check(lab, 2)
    assert not done["ok"] and "Missing: [2]" in done["results"][0]["why"]


def test_erased_records_are_history_and_an_unexplained_gap_in_content_is_not(lab):
    lab.erase_account(lab.alice, now=True)
    witness(lab, *lab.seen)
    got = states(lab)
    assert got[lab.first] == "historical" and "failed" not in got.values()
    assert workspaces.record(lab, 2, lab.first)["receipt"] is None
    lab.db.q("UPDATE events SET detail='{}', salt=NULL, erased=1 WHERE idx=0")
    assert states(lab)[0] == "failed"


def test_one_record_carries_its_checks_its_protection_and_what_belongs_to_it(lab):
    dates = {a["name"]: "2040-01-01" for a in workspaces.crypto(lab, 2)["algorithms"]} | {"ML-DSA-87": "2026-01-01", "SLH-DSA-SHA2-256s": "2045-01-01"}
    lab.clock = lambda: 1766300000
    evidence.configure(lab, dates | {"ML-DSA-87": "2027-01-01"})
    evidence.renew(lab, 400)
    witness(lab, *lab.seen)
    r = workspaces.record(lab, 2, lab.first)
    ok = {c["check"]: c["ok"] for c in r["checks"]}
    assert r["state"] == "verified" and ok["Its log entry is in the log at its number"] and ok["Receipt signature verifies"]
    assert not ok["The person signed for it with an enrolled key"]        # released by the server alone
    assert {(p["name"], p["trusted_until"]) for p in r["protection"]} == {("ML-DSA-87", "2027-01-01"), ("SHA-384", "2040-01-01")}
    assert [(x["algorithm"], x["at"]) for x in r["renewals"]] == [("SLH-DSA-SHA2-256s", 1766300000)]
    assert any(n["kind"] == "document.registered" for n in r["near"])
    done = next(x for x in workspaces.records(lab, 2)["records"] if x["kind"] == "evidence.renewed")
    assert done["related"] == [lab.first] and done["category"] == "protection"


def test_graph_edges_are_verified_only_when_the_check_behind_them_passed(lab):
    box = Recipient(seed=b"b" * 64)
    keys = (W1.alg, W1.public_key(), box.alg, box.public_key())
    lab.enrol_keys(lab.bob, *keys, W1.sign(enrol_message(*keys)))
    dev, _ = lab.enrol_device(lab.alice, "laptop")
    lab.device_finding(dev, lab.alice, {"doc_id": "DOC-A", "sha384": SHA, "containment": 0.9, "seen_at": 1, "path": "x.txt"})
    ack = acknowledge(W1, b"DOC-B", b"s-9", 1766300000, key_id(DIST.alg, DIST.public_key()), box.alg, box.public_key())
    signed, *_ = lab.fetch_signed(lab.bob, "DOC-B", "s-9", 1766300000, ack)
    g = workspaces.graph(lab, 2)
    assert "verified" not in {e["state"] for e in g["edges"]}
    witness(lab, *lab.seen)
    g = workspaces.graph(lab, 2)
    by = {(e["source"], e["label"]): e for e in g["edges"]}
    assert by[(f"copy:{lab.first}", "handed to")]["state"] == "structural"          # nobody signed for that copy
    assert by[(f"copy:{signed.log_index}", "received and signed by")]["state"] == "verified"
    found = next(e for e in g["edges"] if e["label"].startswith("found again"))
    assert found["state"] == "attribution" and found["source"] == "print:DOC-A"
    ids = {n["id"] for n in g["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in g["edges"])
    only = workspaces.graph(lab, 2, person=lab.bob)
    assert {n["label"] for n in only["nodes"] if n["type"] == "recipient"} == {"Bob"}
    assert {n["label"] for n in only["nodes"] if n["type"] == "document"} == {"DOC-B"}


def test_the_inventory_counts_what_is_in_use_and_holds_no_secret(lab):
    witness(lab, *lab.seen)
    got = workspaces.crypto(lab, 2)
    a = {x["name"]: x for x in got["algorithms"]}
    assert {"what": "receipts signed by this server", "n": 1} in a["ML-DSA-87"]["used"]
    assert {"what": "log heads signed by witnesses", "n": 2} in a["ML-DSA-87"]["used"]
    assert a["ML-DSA-87"]["records"] == [lab.first] and a["SHAKE-256"]["records"] == [lab.first]    # inside ML-DSA
    assert a["ML-KEM-768"]["used"] == [] and a["ML-KEM-768"]["family"] == "post-quantum" and a["ML-KEM-768"]["places"]
    assert a["AES-GCM"]["nist"]["words"] == "no end date" and a["scrypt"]["nist"]["words"] == "not in the report"
    assert {k["what"] for k in got["keys"]} >= {"Signs receipts", "Signs the log", "Renews evidence", "Witness: signs log heads"}
    text = json.dumps([got, workspaces.audit(lab, 2), workspaces.records(lab, 2), workspaces.graph(lab, 2), workspaces.record(lab, 2, lab.first)])
    for secret in (b"m" * 32, b"d" * 32, b"l" * 32, b"a" * 32, MARK):
        assert secret.hex() not in text and secret.decode() not in text


def test_a_check_of_the_whole_log_is_itself_in_the_log(lab):
    witness(lab, *lab.seen)
    done = workspaces.check(lab, 2)
    assert done["ok"] and all(r["ok"] for r in done["results"]) and done["counts"]["verified"] == lab.log.size - 1
    past = workspaces.audit(lab, 2)["history"]
    assert [(p["id"], p["ok"], p["by"]) for p in past] == [(done["record"], True, "administrator")]
    assert states(lab)[done["record"]] == "pending"


def test_only_the_administrator_and_the_security_team_get_in_and_their_looks_are_logged(lab):
    soc = lab.create_account("Sam", "soc")
    tokens = {n: lab.issue_user_token(a) for n, a in (("soc", soc), ("person", lab.alice))}
    for a in (soc, lab.alice):
        lab.answer_notice(a, None, lab.notice(a, None)["version"], "agreed")
    srv = make_server(lab, ADMIN, k=2)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        for path in ("records", "documents", "graph", "crypto", "cbom", "audit", f"records/{lab.first}"):
            assert call(url, "/forensics/" + path, "")[0] == 401
            assert call(url, "/forensics/" + path, tokens["person"])[0] == 403
            before = lab.log.size
            assert call(url, "/forensics/" + path, ADMIN)[0] == 200 and lab.log.size == before
            assert call(url, "/forensics/" + path, tokens["soc"])[0] == 200 and lab.log.size == before + 1
        assert call(url, "/forensics/records/99999", ADMIN)[0] == 400
        assert call(url, "/forensics/nothing", ADMIN)[0] == 404
        assert call(url, "/forensics/check", tokens["person"], "POST", {})[0] == 403
        assert call(url, "/forensics/check", tokens["soc"], "POST", {})[1]["ok"] is True
        assert workspaces.audit(lab, 2)["history"][0]["by"] == "Sam"
        assert [e["detail"]["what"] for e in lab.timeline(soc) if e["kind"] == "soc.viewed"][:3] == ["records", "documents", "graph"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_older_records_come_in_pages(lab, monkeypatch):
    monkeypatch.setattr(workspaces, "NEWEST", 4)
    first = workspaces.records(lab, 2)
    assert [r["id"] for r in first["records"]] == list(range(lab.log.size - 4, lab.log.size))
    older = workspaces.records(lab, 2, first["start"])
    assert older["records"][-1]["id"] == first["start"] - 1 and older["size"] == first["size"]


def _pages(c, **only):
    """The numbers of all records, loaded page by page from the newest on, as the console does it."""
    got, before = [], None
    while before != 0:
        page = workspaces.records(c, 2, before, **only)
        ids = [r["id"] for r in page["records"]]
        assert ids == sorted(ids) and len(ids) <= workspaces.NEWEST and page["start"] < (page["size"] if before is None else before)
        got, before = ids + got, page["start"]
    return got


def test_what_a_person_a_document_or_the_cases_have_on_record_is_found_however_old_it_is(lab, monkeypatch):
    """In a long log somebody's last event can be older than the newest records. That must not look like "nothing on record"."""
    found = {"sha384": SHA, "containment": 1.0, "seen_at": 1}
    old = [lab.device_finding(lab.enrol_device(lab.alice, "laptop")[0], lab.alice, found | {"doc_id": "DOC-A", "path": "copy.txt"}), lab.public_finding(found | {"doc_id": "DOC-A", "source": "https://example.org/x"})]
    for n in range(9):
        lab.record_release("DOC-B", lab.bob, f"later-{n}")
    everything = {r["id"]: r for r in workspaces.records(lab, 2)["records"]}
    monkeypatch.setattr(workspaces, "NEWEST", 3)
    first = workspaces.records(lab, 2)
    assert not any(r["account_id"] == lab.alice or r["doc_id"] == "DOC-A" or "case" in r for r in first["records"])       # nothing about her among the newest
    assert first["people"] == {lab.alice: "Alice", lab.bob: "Bob"} and first["docs"] == ["DOC-A", "DOC-B"]                  # but she can be chosen
    assert _pages(lab) == sorted(everything) == list(range(lab.log.size))
    assert _pages(lab, person=lab.alice) == [e["log_index"] for e in lab.timeline(lab.alice)] != []
    assert _pages(lab, doc="DOC-A") == [i for i, r in everything.items() if r["doc_id"] == "DOC-A"]
    assert _pages(lab, doc="DOC-A", person=lab.alice) == [lab.first, lab.first + 1, old[0]] and _pages(lab, doc="DOC-A", person=lab.bob) == []
    cases = workspaces.records(lab, 2, cases=True)["records"]
    assert cases == [everything[i] for i in old] and [r["case"] for r in cases] == ["open", "open"]              # the same record with the same result of its check
    assert workspaces.records(lab, 2, person=999) | {"covered": 0} == {"size": lab.log.size, "k": 2, "covered": 0, "start": 0, "records": [], "heads": [], "missing": [], "holes": [], "people": {}, "docs": []}


def test_a_look_at_the_records_of_one_person_or_document_says_whose_they_were(lab):
    sam = lab.create_account("Sam", "soc")
    for asked, said in (({"person": [str(lab.alice)]}, {"what": "timeline", "target": lab.alice}), ({"doc": ["DOC-A"]}, {"what": "records", "target": "DOC-A"}),
                        ({"cases": ["1"]}, {"what": "records", "target": None}), ({"person": ["0"]}, {"what": "records", "target": None})):
        before = lab.log.size
        workspaces.route(lab, 2, None, "GET", ["records"], asked)
        assert lab.log.size == before                   # the administrator's looks are not on anybody's timeline
        got = workspaces.route(lab, 2, sam, "GET", ["records"], asked)
        assert lab.log.size == before + 1 and lab.timeline(sam)[-1]["detail"] == said
        assert {r["account_id"] for r in got["records"]} == {lab.alice} if said["what"] == "timeline" else got["records"] is not None


class _Counted:
    """A lock that counts how often somebody came through."""

    def __init__(self):
        self.lock, self.n = threading.Lock(), 0

    def __enter__(self):
        self.lock.acquire()
        self.n += 1

    def __exit__(self, *_):
        self.lock.release()


def test_people_who_ask_at_the_same_time_share_an_answer_that_was_begun_after_they_asked():
    pages, go, got, runs = workspaces.Together(), threading.Event(), {}, []
    pages.door = _Counted()

    def make():
        runs.append(len(runs) + 1)
        assert go.wait(20)
        if runs[-1] == 3:
            raise ValueError("the third one fails")
        return runs[-1]

    def ask(who, page="audit"):
        try:
            got[who] = pages.get((page,), make)
        except ValueError as e:
            got[who] = str(e)

    def came(n):
        until = time.monotonic() + 20
        while pages.door.n < n and time.monotonic() < until:
            time.sleep(.005)
        assert pages.door.n == n
    crowd = [threading.Thread(target=ask, args=("first",))]
    crowd[0].start()
    came(2)                                             # in through the door, and out of the waiting list when the work began
    crowd += [threading.Thread(target=ask, args=(who,)) for who in ("b", "c", "d")]
    for t in crowd[1:]:
        t.start()
    came(5)
    assert runs == [1] and not got                      # b, c and d wait for the next answer: the one at work was begun before they asked
    go.set()
    for t in crowd:
        t.join(20)
    assert got == {"first": 1, "b": 2, "c": 2, "d": 2} and runs == [1, 2] and not pages.waiting
    ask("e")
    ask("f")
    assert got["e"] == "the third one fails" and got["f"] == 4                                      # and a page that failed does not stay broken


def test_the_pages_are_the_same_whether_they_are_shared_or_not(lab):
    for name, one, args in (("records", workspaces.records, (2,)), ("documents", workspaces.documents, ()), ("graph", workspaces.graph, (2,)), ("crypto", workspaces.crypto, (2,)), ("audit", workspaces.audit, (2,))):
        assert workspaces.route(lab, 2, None, "GET", [name], {}) == one(lab, *args), name
