"""A person's own signature in the receipt, over HTTP and the command line (receipts v2, central.fetch_signed)."""
import json
import threading
import time

import pytest

from leaktrace.central import Central, CentralError, ack_from, ack_json, cosign_remote, enrol_message, make_server, receipt_from
from leaktrace.cli import main
from leaktrace.gate import KeyReleaseGate
from leaktrace.pqcore import MLDSASigner, PQError, Recipient, WrappedKey
from leaktrace.receipts import acknowledge, key_id, verify_acknowledged
from leaktrace.witness import Witness

from test_central import ADMIN, DIST, LOGK, POLICY, W1, agree, call, dbpath  # noqa: F401 (dbpath is a fixture)
from test_leakwatch import synthetic_doc

DIST_ID = key_id(DIST.alg, DIST.public_key())


@pytest.fixture
def people(dbpath):  # noqa: F811
    now = int(time.time())
    c = Central(dbpath, clock=lambda: now, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.register_document("DOC-A", "Q4", synthetic_doc(1), ["finance"])
    c.register_document("DOC-B", "Q5", synthetic_doc(2), ["board"])
    out = {}
    for i, name in enumerate(("Alice", "Bob")):
        a, s, box = c.create_account(name, "finance"), MLDSASigner(seed=bytes([i + 1]) * 32), Recipient(seed=bytes([i + 9]) * 64)
        keys = (s.alg, s.public_key(), box.alg, box.public_key())
        c.enrol_keys(a, *keys, s.sign(enrol_message(*keys)))
        out[name] = (a, s, box)
    return c, now, out


def ack(person, now, doc=b"DOC-A", session=b"s1", dist=DIST_ID, box=None):
    _, s, own = person
    box = box or own
    return acknowledge(s, doc, session, now, dist, box.alg, box.public_key())


def test_a_signed_open_is_evidence_the_gate_accepts(people):
    c, now, p = people
    a, s, box = p["Alice"]
    r, name, sealed = c.fetch_signed(a, "DOC-A", "s1", now, ack(p["Alice"], now))
    assert name == "DOC-A.txt" and verify_acknowledged(r, {key_id(s.alg, s.public_key()): (s.alg, s.public_key())})
    assert verify_acknowledged(receipt_from(json.loads(json.dumps(c.timeline(a)[-2]["detail"]["receipt"]))), c.recipient_keys(a))
    w = WrappedKey(sealed["alg"], *(bytes.fromhex(sealed[f]) for f in ("kem_ciphertext", "nonce", "ciphertext")))
    assert len(box.unwrap(w, r.body())) == 32
    with pytest.raises(PQError):
        p["Bob"][2].unwrap(w, r.body())                                   # only the key Alice named opens it
    assert c.verify_log() and [x["ok"] for x in c.verify_receipt(r, 1)][-1] is True


def test_what_was_not_signed_by_this_person_for_this_release_is_refused(people):
    c, now, p = people
    a, b = p["Alice"][0], p["Bob"][0]
    size = c.log.size
    for who, doc, session, at, k, why in [
            (a, "DOC-A", "s1", now, ack(p["Bob"], now), "not enrolled for you"),                # Bob's signature, Alice's name
            (a, "DOC-A", "s2", now, ack(p["Alice"], now), "does not verify"),                   # another session
            (a, "DOC-A", "s1", now + 1, ack(p["Alice"], now), "does not verify"),               # another time
            (a, "DOC-A", "s1", now, ack(p["Alice"], now, doc=b"DOC-B"), "does not verify"),     # another document
            (a, "DOC-A", "s1", now, ack(p["Alice"], now, dist=b"x" * 48), "does not verify"),   # another distributor
            (a, "DOC-A", "s1", now, ack(p["Alice"], now, box=p["Bob"][2]), "delivery key"),     # delivered to somebody else
            (a, "DOC-A", "s1", now - 9999, ack(p["Alice"], now - 9999), "clock")]:
        with pytest.raises(CentralError, match=why):
            c.fetch_signed(who, doc, session, at, k)
    assert c.log.size == size and c.recipients("DOC-A") == []             # nothing was released or logged
    with pytest.raises(PermissionError):
        c.fetch_signed(b, "DOC-B", "s1", now, ack(p["Bob"], now, doc=b"DOC-B"))        # keys do not replace the role check


def test_one_signature_gives_one_release(people):
    c, now, p = people
    a, k = p["Alice"][0], ack(p["Alice"], now)
    c.fetch_signed(a, "DOC-A", "s1", now, k)
    with pytest.raises(CentralError, match="already used"):
        c.fetch_signed(a, "DOC-A", "s1", now, k)
    assert c.verify_log()


def test_keys_need_proof_of_possession_and_belong_to_one_person(people):
    c, _, p = people
    s, box = MLDSASigner(seed=b"x" * 32), Recipient(seed=b"y" * 64)
    keys = (s.alg, s.public_key(), box.alg, box.public_key())
    a, bob = p["Alice"], p["Bob"]
    with pytest.raises(CentralError, match="does not verify"):
        c.enrol_keys(a[0], *keys, a[1].sign(enrol_message(*keys)))
    with pytest.raises(CentralError, match="unknown key type"):
        c.enrol_keys(a[0], "RSA", *keys[1:], b"")
    own = (a[1].alg, a[1].public_key(), a[2].alg, a[2].public_key())
    with pytest.raises(CentralError, match="already enrolled"):
        c.enrol_keys(bob[0], *own, a[1].sign(enrol_message(*own)))


def test_erasing_a_signed_receipt_keeps_the_log_and_saved_proofs_valid(people):
    c, now, p = people
    a, s, _ = p["Alice"]
    r, _, _ = c.fetch_signed(a, "DOC-A", "s1", now, ack(p["Alice"], now))
    kid = key_id(s.alg, s.public_key())
    c.erase_account(a, now=True)
    rows = b"".join(bytes(e) for (e,) in c.db.q("SELECT entry FROM events"))
    assert kid not in rows and kid.hex() not in json.dumps([d for (d,) in c.db.q("SELECT detail FROM events")])
    assert kid not in c.recipient_keys() and c.verify_log()
    again = c._load_log()
    from leaktrace.receipts import verify_logged
    assert verify_logged(r, DIST.public_key(), again.size, again.inclusion_proof(r.log_index), again.root())    # who kept a receipt can still prove it


def test_command_line_keys_and_signed_open(people, tmp_path, monkeypatch, capsys):
    c, _, _ = people
    srv = make_server(c, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        carol = c.create_account("Carol", "finance")
        tok = c.issue_user_token(carol)
        agree(url, tok)
        monkeypatch.setenv("LEAKTRACE_TOKEN", tok)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(SystemExit, match="leaktrace keys"):
            main(["open", "--server", url, "--doc", "DOC-A", "--out", "x.txt", "--keys", "mine"])
        assert main(["keys", "--server", url, "--keys", "mine"]) == 0
        [kid] = c.recipient_keys(carol)
        assert kid.hex() in capsys.readouterr().out
        assert main(["open", "--server", url, "--doc", "DOC-A", "--out", "a.txt", "--keys", "mine"]) == 0
        assert (tmp_path / "a.txt").read_text(encoding="utf-8") == synthetic_doc(1)
        receipt = json.loads((tmp_path / "a.txt.receipt.json").read_text())
        assert ack_json(ack_from(receipt["ack"])) == receipt["ack"]
        c.add_witness(W1.alg, W1.public_key(), "w1")
        cosign_remote(url, Witness(W1, LOGK.public_key()), lambda m, path, b: call(url, path, ADMIN, m, b)[1])
        checks = call(url, "/verify", "", "POST", {"receipt": receipt})[1]["checks"]
        assert [x["ok"] for x in checks] == [True] * 5
        gate = KeyReleaseGate(DIST.public_key(), LOGK.public_key(), {key_id(W1.alg, W1.public_key()): (W1.alg, W1.public_key())}, 1,
                              {b"DOC-A": b"k" * 32}, recipient_keys=c.recipient_keys())
        assert gate.release(c.release_request(receipt["log_index"], 1)) == b"k" * 32
        assert main(["open", "--server", url, "--doc", "DOC-B", "--out", "b.txt", "--keys", "mine"]) == 1        # role check first
        assert not (tmp_path / "b.txt").exists()
        # the same keys on another computer
        import getpass
        said = iter(["a long passphrase", "another one here", "a long passphrase", "a long passphrase", "a long passphrase"])
        monkeypatch.setattr(getpass, "getpass", lambda text: next(said))
        with pytest.raises(SystemExit, match="differ"):
            main(["keys", "--server", url, "--keys", "mine", "--backup", "k.json"])
        assert main(["keys", "--server", url, "--keys", "mine", "--backup", "k.json"]) == 0
        assert main(["keys", "--server", url, "--keys", "other", "--restore", "k.json"]) == 0
        assert main(["open", "--server", url, "--doc", "DOC-A", "--out", "c.txt", "--keys", "other"]) == 0 and len(c.recipient_keys(carol)) == 1
        # a server that signs with another key than the one noted
        c.distributor = MLDSASigner(seed=b"n" * 32)
        with pytest.raises(SystemExit, match="other signing keys"):
            main(["open", "--server", url, "--doc", "DOC-A", "--out", "d.txt", "--keys", "mine"])
        assert not (tmp_path / "d.txt").exists()
        assert main(["keys", "--server", url, "--keys", "mine", "--settle"]) == 0
        assert main(["open", "--server", url, "--doc", "DOC-A", "--out", "d.txt", "--keys", "mine"]) == 0
    finally:
        srv.shutdown()
        srv.server_close()
