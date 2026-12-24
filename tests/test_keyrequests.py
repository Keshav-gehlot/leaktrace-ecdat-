"""Key requests: signed by the person, seen by witnesses, checked by the gate, collected a few times only (keyrequests.py)."""
import base64
import json

import pytest
from test_central import ADMIN, DIST, LOGK, POLICY, W1, W2, dbpath  # noqa: F401 (dbpath is a fixture)
from test_leakwatch import synthetic_doc
from test_mail import Clock, http
from test_services import serve

from leaktrace import keyrequests, mail, sharing
from leaktrace.central import AccessDenied, Central, CentralError, _open, ack_json, enrol_message, receipt_from
from leaktrace.cli import main
from leaktrace.gate import REASONS
from leaktrace.pqcore import MLDSASigner, Recipient, WrappedKey
from leaktrace.receipts import acknowledge, key_id, verify_acknowledged
from leaktrace.witness import Witness

DAY = 86400
DIST_ID = key_id(DIST.alg, DIST.public_key())


class Person:
    def __init__(self, c, name, role, n):
        self.c, self.sign, self.box = c, MLDSASigner(seed=bytes([n]) * 32), Recipient(seed=bytes([n]) * 64)
        self.id = c.create_account(name, role)
        keys = (self.sign.alg, self.sign.public_key(), self.box.alg, self.box.public_key())
        c.enrol_keys(self.id, *keys, self.sign.sign(enrol_message(*keys)))

    def ack(self, doc="PLAN", session="s1", at=None, box=None):
        box = box or self.box
        return acknowledge(self.sign, doc.encode(), session.encode(), int(self.c.clock()) if at is None else at, DIST_ID, box.alg, box.public_key())

    def ask(self, doc="PLAN", session="s1"):
        return keyrequests.ask(self.c, self.id, doc, session, int(self.c.clock()), self.ack(doc, session))["request"]

    def open(self, got):
        r, s = receipt_from(got["receipt"]), got["sealed"]
        key = self.box.unwrap(WrappedKey(s["alg"], *(bytes.fromhex(s[f]) for f in ("kem_ciphertext", "nonce", "ciphertext"))), r.body())
        return _open(key, base64.b64decode(s["content_b64"]), r.body())


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.asha, c.ben = Person(c, "Asha", "finance", 1), Person(c, "Ben", "sales", 2)
    c.register_document("PLAN", "Plan", synthetic_doc(1), roles=["finance"])
    c.add_witness(W1.alg, W1.public_key(), "w1")
    c.w = Witness(W1, LOGK.public_key())
    return c


def cosign(c, w=None):
    w = w or c.w
    sth = c.head()
    last = w.latest
    proof = c.log.consistency_proof(last.tree_size, sth.tree_size) if last and last.tree_size < sth.tree_size else []
    c.add_cosignature(sth.tree_size, w.cosign(sth, proof))


def kinds(c):
    return [k for (k,) in c.db.q("SELECT kind FROM events ORDER BY idx")]


def states(c, who, k=1):
    r = keyrequests.status(c, k, who.id)[0]
    return r["state"], [s["state"] for s in r["steps"]]


def test_no_key_leaves_before_a_witness_has_signed(c):
    n = c.asha.ask()
    assert states(c, c.asha) == ("waiting", ["passed", "passed", "waiting"] + ["not reached"] * 3)
    with pytest.raises(keyrequests.NotYet, match="witnessed"):
        keyrequests.release(c, c.asha.id, n, 1)
    assert "key.released" not in kinds(c) and "key.refused" not in kinds(c)
    cosign(c)
    assert states(c, c.asha) == ("ready", ["passed"] * 6)
    got = keyrequests.release(c, c.asha.id, n, 1)
    assert c.asha.open(got).decode() == synthetic_doc(1) and got["filename"] == "PLAN.txt"
    assert verify_acknowledged(receipt_from(got["receipt"]), c.recipient_keys(c.asha.id))
    assert kinds(c)[-1] == "key.released" and c.verify_log()


def test_a_signature_from_before_the_request_does_not_count(c):
    cosign(c)
    n = c.asha.ask()
    state, steps = states(c, c.asha)
    assert state == "waiting" and "passed" == steps[0]
    with pytest.raises(keyrequests.NotYet):
        keyrequests.release(c, c.asha.id, n, 1)
    cosign(c)
    assert keyrequests.release(c, c.asha.id, n, 1)


def test_two_witnesses_where_two_are_needed(c):
    c.add_witness(W2.alg, W2.public_key(), "w2")
    n = c.asha.ask()
    cosign(c)
    r = keyrequests.status(c, 2, c.asha.id)[0]
    assert (r["signed"], r["needed"], r["state"]) == (1, 2, "waiting")
    with pytest.raises(keyrequests.NotYet):
        keyrequests.release(c, c.asha.id, n, 2)
    cosign(c, Witness(W2, LOGK.public_key()))
    assert keyrequests.release(c, c.asha.id, n, 2)


def test_only_the_person_who_signed_gets_the_key(c):
    n = c.asha.ask()
    cosign(c)
    with pytest.raises(CentralError, match="no such request"):
        keyrequests.release(c, c.ben.id, n, 1)
    assert keyrequests.status(c, 1, c.ben.id) == [] and len(keyrequests.status(c, 1)) == 1
    got = keyrequests.release(c, c.asha.id, n, 1)
    with pytest.raises(Exception):
        c.ben.open(got)


def test_who_may_not_open_the_document_cannot_ask(c):
    before = c.log.size
    with pytest.raises(AccessDenied):
        c.ben.ask()
    assert kinds(c)[before:] == ["access.denied"] and keyrequests.status(c, 1) == []


@pytest.mark.parametrize("change", ["session", "time", "other box", "stale"])
def test_an_acknowledgement_for_something_else_is_refused(c, change):
    now, me, before = int(c.clock()), c.asha, kinds(c)
    ack = {"session": lambda: me.ack(session="s2"), "time": lambda: me.ack(at=now - 1), "other box": lambda: me.ack(box=c.ben.box), "stale": lambda: me.ack(at=now - 7200)}[change]()
    with pytest.raises(CentralError):
        keyrequests.ask(c, me.id, "PLAN", "s1", now - 7200 if change == "stale" else now, ack)
    assert keyrequests.status(c, 1) == [] and "document.released" not in kinds(c)[len(before):]


def test_a_request_is_collected_three_times_at_most(c):
    n = c.asha.ask()
    cosign(c)
    for i in range(keyrequests.TIMES):
        assert c.asha.open(keyrequests.release(c, c.asha.id, n, 1))
    with pytest.raises(CentralError, match="ask again"):
        keyrequests.release(c, c.asha.id, n, 1)
    r = keyrequests.status(c, 1)[0]
    assert (r["state"], r["times"], r["times_left"]) == ("used", 3, 0) and kinds(c).count("key.released") == 3


def test_a_request_gets_too_old(c):
    n = c.asha.ask()
    cosign(c)
    c.clock.now += keyrequests.OPEN_FOR
    assert states(c, c.asha)[0] == "expired"
    with pytest.raises(CentralError, match="too old"):
        keyrequests.release(c, c.asha.id, n, 1)


def test_access_that_ended_in_between_stops_the_key(c):
    sharing.share(c, "PLAN", "person", c.ben.id, int(c.clock()) + DAY)
    n = c.ben.ask()
    cosign(c)
    c.clock.now += DAY
    assert states(c, c.ben)[0] == "ended"
    with pytest.raises(AccessDenied):
        keyrequests.release(c, c.ben.id, n, 1)
    assert "key.released" not in kinds(c)


def test_a_receipt_changed_in_the_database_is_refused_and_reported(c):
    n = c.asha.ask()
    detail = json.loads(c.db.q("SELECT detail FROM events WHERE idx=?", (n,))[0][0])
    detail["receipt"]["session_id"] = "another session"
    c.db.q("UPDATE events SET detail=? WHERE idx=?", (json.dumps(detail), n))
    cosign(c)
    assert states(c, c.asha) == ("failed", ["failed"] + ["not reached"] * 5)
    told = []
    c.alert = lambda kind, doc, idx: told.append((kind, doc))
    with pytest.raises(AccessDenied, match=REASONS[0]):
        keyrequests.release(c, c.asha.id, n, 1)
    assert kinds(c)[-1] == "key.refused"


def test_when_it_is_the_only_way_nothing_else_opens(c):
    keyrequests.set_only_way(c, True, 1)
    with pytest.raises(CentralError, match="Key requests"):
        c.fetch_file(c.asha.id, "PLAN", "s9")
    now = int(c.clock())
    with pytest.raises(CentralError, match="Key requests"):
        c.fetch_signed(c.asha.id, "PLAN", "s9", now, c.asha.ack(session="s9"))
    assert "document.released" not in kinds(c)
    n = c.asha.ask()
    cosign(c)
    assert keyrequests.release(c, c.asha.id, n, 1)
    keyrequests.set_only_way(c, False, 1)
    assert c.fetch_file(c.asha.id, "PLAN", "s10")
    assert kinds(c).count("key.policy") == 2


def test_the_only_way_needs_enough_witnesses(c):
    with pytest.raises(CentralError, match="add 2 witness"):
        keyrequests.set_only_way(c, True, 2)
    assert not keyrequests.only_way(c)


def test_a_protected_file_in_mail_waits_for_the_witnesses_too(c):
    c.answer_notice(c.asha.id, None, c.notice(c.asha.id, None)["version"], "agreed")
    m = mail.send(c, c.asha.id, ["asha"], "", "", [("plan.txt", synthetic_doc(1).encode())])
    assert mail.file(c, c.asha.id, None, m, 0)
    keyrequests.set_only_way(c, True, 1)
    before = kinds(c)
    with pytest.raises(PermissionError, match="PLAN.*Key requests"):
        mail.file(c, c.asha.id, None, m, 0)
    assert "document.released" not in kinds(c)[len(before):]


def test_erasure_takes_the_requests_along(c):
    c.asha.ask()
    c.erase_account(c.asha.id, now=True)
    assert c.db.q("SELECT COUNT(*) FROM key_requests")[0][0] == 0 and keyrequests.status(c, 1) == [] and c.verify_log()


def test_over_http(c):
    with serve(c) as url:
        tok = {p: c.issue_user_token(p.id) for p in (c.asha, c.ben)}
        for p in tok:
            c.answer_notice(p.id, None, c.notice(p.id, None)["version"], "agreed")
        me, now = c.asha, int(c.clock())
        assert http(url, tok[me], "GET", "/me/keys")[1][0]["key_id"] == key_id(me.sign.alg, me.sign.public_key()).hex()
        body = {"doc_id": "PLAN", "session_id": "s1", "issued_at": now, "ack": ack_json(me.ack())}
        assert http(url, "", "POST", "/key-requests", body)[0] == 401
        assert http(url, tok[c.ben], "POST", "/key-requests", body)[0] in (400, 403)
        s, got = http(url, tok[me], "POST", "/key-requests", body)
        n = got["request"]
        assert s == 200 and "sealed" not in got
        s, got = http(url, tok[me], "POST", f"/key-requests/{n}/release", {})
        assert s == 409 and got["waiting"]
        cosign(c)
        s, got = http(url, tok[me], "POST", f"/key-requests/{n}/release", {})
        assert s == 200 and me.open(got).decode() == synthetic_doc(1)
        assert http(url, tok[c.ben], "POST", f"/key-requests/{n}/release", {})[0] == 400
        assert http(url, ADMIN, "POST", f"/key-requests/{n}/release", {})[0] == 404          # not even the administrator collects a person's key
        assert http(url, tok[me], "POST", "/key-requests/policy", {"only_way": True})[0] == 404
        assert http(url, ADMIN, "POST", "/key-requests/policy", {"only_way": "yes"})[0] == 400
        assert http(url, ADMIN, "POST", "/key-requests/policy", {"only_way": True}) == (200, {"only_way": True})
        s, all_ = http(url, ADMIN, "GET", "/key-requests")
        assert all_["only_way"] and all_["requests"][0]["name"] == "Asha" and all_["requests"][0]["times"] == 1


def test_a_witness_that_keeps_signing(c, tmp_path, monkeypatch, capsys):
    from leaktrace import cli
    with serve(c) as url:
        monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", ADMIN)
        turns = []

        def wait(seconds):
            turns.append(seconds)
            if len(turns) == 2:
                c.asha.ask()                    # the log grows while the witness sleeps
            if len(turns) == 4:
                raise KeyboardInterrupt
        monkeypatch.setattr(cli._keep_signing, "__defaults__", (wait,))
        assert main(["cosign", "--server", url, "--keys", str(tmp_path), "--name", "auto", "--register", "--every", "1"]) == 0
        assert turns == [5] * 4
        out, err = capsys.readouterr()
        assert "clock differs too much" in err      # the test server's clock is years ahead: no draws from this witness, but it goes on signing
        assert out.count("{") == 3              # at the start, after its own registration and after the request; not in the fourth turn, when nothing was new
        assert states(c, c.asha)[0] == "ready"
