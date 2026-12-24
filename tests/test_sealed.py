"""Documents and mail that the server cannot open alone (sealed.py)."""
import base64
import json
import secrets
import threading

import pytest
from test_browser_keys import js
from test_central import ADMIN, DIST, LOGK, POLICY, W1, W2, agree, dbpath  # noqa: F401 (dbpath is a fixture)
from test_keyrequests import Person, cosign, kinds, states
from test_leakwatch import synthetic_doc
from test_mail import Clock, http

from leaktrace import fetch, keyrequests, mail, personal, sealed, sharing
from leaktrace.central import AccessDenied, Central, CentralError, make_server
from leaktrace.cli import main
from leaktrace.leakwatch import Index
from leaktrace.pqcore import MLDSASigner, PQError, Recipient
from leaktrace.receipts import key_id
from leaktrace.witness import Witness

ID = lambda w: key_id(w.alg, w.public_key()).hex()
BOX = {W1: Recipient(seed=b"7" * 64), W2: Recipient(seed=b"8" * 64)}
TEXT = synthetic_doc(3)


@pytest.fixture
def c(dbpath, monkeypatch):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    monkeypatch.setattr(personal.time, "time", c.clock)
    c.set_policy(POLICY | {"sealed": True})
    c.asha, c.ben = Person(c, "Asha", "finance", 1), Person(c, "Ben", "finance", 2)
    c.add_witness(W1.alg, W1.public_key(), "w1")
    c.w, c.state = Witness(W1, LOGK.public_key()), {}
    return c


def turn(c, w=W1, witness=None, state=None, change=lambda b: b, answer=lambda a: a):
    send = lambda b: answer(json.loads(json.dumps(sealed.route(c, False, "POST", ["witness"], lambda: change(b)))))
    return sealed.witness_turn(w, BOX[w], witness or c.w, c.state if state is None else state, lambda s: json.dumps(s), send)


def add(c, doc="SEAL", known=(W1,), roles=("finance",)):
    turn(c)
    ix = Index()
    ix.register(doc, TEXT)
    parts = sealed.seal(doc, TEXT.encode(), sealed.witnesses(c)["witnesses"], {ID(w): (w.alg, w.public_key()) for w in known})
    return sealed.add(c, {"doc_id": doc, "title": "Sealed", "roles": list(roles), "filename": "s.txt", "prints": ix.export()[doc]} | parts)


def opened(c, who, n):
    got = keyrequests.release(c, who.id, n, 1)
    from leaktrace.central import receipt_from
    return sealed.join("SEAL", who.open(got), got["halves"], who.box, receipt_from(got["receipt"]).body())


# --- documents ---
def test_a_sealed_document_opens_only_after_a_witness_gave_its_half(c):
    assert add(c) == {"doc_id": "SEAL", "witnesses": 1, "fingerprinted": True}
    n = c.asha.ask("SEAL")
    assert states(c, c.asha) == ("waiting", ["passed", "passed", "waiting", "not reached", "not reached", "not reached", "not reached"])
    assert turn(c) == (0, [])                   # the witness has not signed a head with this release: the server does not even ask it
    cosign(c)
    assert states(c, c.asha) == ("waiting", ["passed"] * 6 + ["waiting"])
    with pytest.raises(keyrequests.NotYet, match="half"):
        keyrequests.release(c, c.asha.id, n, 1)
    assert "key.released" not in kinds(c)
    assert turn(c) == (1, []) and turn(c) == (0, [])
    assert states(c, c.asha)[0] == "ready" and opened(c, c.asha, n) == TEXT.encode()
    assert c.state["given"][0] | {"at": 0} == {"at": 0, "document": "SEAL", "log_index": n, "key_id": ID(c.asha.sign)}
    assert c.verify_log()


def test_nothing_the_server_holds_opens_the_document(c):
    add(c)
    d = json.loads(c.kept_file("SEAL")[1])
    [kept] = [json.loads(h) for (h,) in c.db.q("SELECT halves FROM sealed_docs")]
    data = base64.b64decode(d["content_b64"])
    from leaktrace.central import _open
    for key in (bytes.fromhex(d["half"]), c.master_key, bytes(32)):
        with pytest.raises(Exception):  # noqa: B017  (a failed decryption, whatever it is called)
            _open(key, data, sealed.TAG + b"SEAL")
    with pytest.raises(PQError):
        BOX[W2].unwrap(sealed.wrapped_from(kept[ID(W1)]), b"")
    words = " ".join(TEXT.split()[:6]).encode()
    assert words not in c.kept_file("SEAL")[1] and words not in data
    c.set_policy(POLICY | {"sealed": True, "personal_copies": True})
    for call in (lambda: c.fetch_file(c.asha.id, "SEAL", "s"), lambda: personal.switch_on(c, "SEAL", list(range(40)), []), lambda: personal.suggest(c, "SEAL", [])):
        with pytest.raises((CentralError, ValueError), match="sealed"):
            call()
    with pytest.raises(CentralError, match="cannot show"):
        sharing.share(c, "SEAL", "role", "finance", look_only=True)


def test_copies_of_a_sealed_document_are_still_recognised(c):
    add(c)
    best, _ = c.compare(TEXT.encode(), __import__("time").monotonic() + 60)
    assert best["SEAL"][0] > 0.95
    assert [f["sealed"] for f in sharing.files_for(c, c.asha.id)] == [True]
    from leaktrace import reworded
    assert reworded.index(c).possible(TEXT) == []       # no rewording hints: they need the text


@pytest.mark.parametrize("change,why", [
    (lambda o: o["recipient"].update(kem_key=Recipient(seed=b"x" * 64).public_key().hex()), "delivery key is not the one"),
    (lambda o: o["recipient"].update(public_key=MLDSASigner(seed=b"x" * 32).public_key().hex()), "did not acknowledge"),
    (lambda o: o["receipt"].update(session_id="other"), "receipt signature"),
    (lambda o: o.update(proof=o["proof"][:-1] + ["00" * 48]), "not included"),
    (lambda o: o.update(sha384="00" * 48), "unwrap failed"),
])
def test_the_witness_checks_everything_itself(c, change, why):
    add(c)
    c.asha.ask("SEAL")
    cosign(c)

    def answer(a):
        for o in a.get("open", []):
            change(o)
        return a
    done, refused = turn(c, answer=answer)
    assert done == 0 and len(refused) == 1 and why in refused[0]
    assert "given" not in c.state or not c.state["given"]
    assert not c.db.q("SELECT 1 FROM sealed_halves")


def test_a_witness_gives_nothing_when_the_receipt_key_changes(c):
    add(c)
    c.asha.ask("SEAL")
    cosign(c)
    c.state["distributor"] = {"alg": W2.alg, "public_key": W2.public_key().hex()}
    done, refused = turn(c)
    assert done == 0 and "has changed" in refused[0]


def test_one_of_two_witnesses_is_enough_and_a_wrong_half_does_not_hide_the_right_one(c):
    c.add_witness(W2.alg, W2.public_key(), "w2")
    w2, s2 = Witness(W2, LOGK.public_key()), {}
    turn(c, W2, w2, s2)
    assert add(c, known=(W1, W2))["witnesses"] == 2
    n = c.ben.ask("SEAL")
    cosign(c, w2)
    assert turn(c, W2, w2, s2) == (1, [])
    assert opened(c, c.ben, n) == TEXT.encode()
    from leaktrace.central import receipt_from
    got = keyrequests.release(c, c.ben.id, n, 1)
    r = receipt_from(got["receipt"]).body()
    wrong = sealed.wrapped_json(sealed.wrap(c.ben.box.public_key(), secrets.token_bytes(32), r))
    assert sealed.join("SEAL", c.ben.open(got), [wrong, *got["halves"]], c.ben.box, r) == TEXT.encode()
    with pytest.raises(PQError, match="do not open"):
        sealed.join("SEAL", c.ben.open(got), [wrong], c.ben.box, r)


def test_only_a_witness_the_owner_knows_gets_a_half(c):
    turn(c)
    boxes = sealed.witnesses(c)["witnesses"]
    with pytest.raises(PQError, match="no witness you trust"):
        sealed.seal("X", b"text", boxes, {ID(W2): (W2.alg, W2.public_key())})
    boxes[ID(W1)]["public_key"] = Recipient(seed=b"x" * 64).public_key().hex()      # the server puts its own delivery key there
    with pytest.raises(PQError, match="no witness you trust"):
        sealed.seal("X", b"text", boxes, {ID(W1): (W1.alg, W1.public_key())})


def test_what_is_refused(c):
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, W2, Witness(W2, LOGK.public_key()), {})
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, change=lambda b: b | {"size": 99})                  # changed on its way
    assert sealed.route(c, False, "POST", [], dict) == (404, {"error": "not found"})
    good = {"doc_id": "A", "half": "00" * 32, "halves": {}, "content_b64": "", "prints": []}
    for change in ({}, {"half": "00"}, {"halves": {"nobody": sealed.wrapped_json(sealed.wrap(BOX[W1].public_key(), bytes(32), b""))}}):
        with pytest.raises(CentralError, match="needs an ID"):
            sealed.add(c, good | change)
    turn(c)
    halves = {ID(W1): sealed.wrapped_json(sealed.wrap(BOX[W1].public_key(), bytes(32), b""))}
    for prints in ([-1], ["x"], "no", [1 << 64]):
        with pytest.raises(CentralError, match="bad fingerprint"):
            sealed.add(c, good | {"halves": halves, "prints": prints})
    c.set_policy(POLICY)
    with pytest.raises(CentralError, match="privacy settings"):
        sealed.add(c, good | {"halves": halves})
    assert "SEAL" not in [d for (d,) in c.db.q("SELECT doc_id FROM documents")]


def test_erasure_takes_the_halves_along(c):
    add(c)
    c.asha.ask("SEAL")
    cosign(c)
    turn(c)
    assert c.db.q("SELECT 1 FROM sealed_halves")
    c.erase_account(c.asha.id)
    assert not c.db.q("SELECT 1 FROM sealed_halves") and c.verify_log()


# --- mail ---
LETTER = {"subject": "Terms", "text": "Only for you.", "files": [{"name": "a.txt", "content_b64": base64.b64encode(TEXT.encode()).decode()}]}


def letter(c, who, *to, message=LETTER):
    boxes = [(p.box.alg, p.box.public_key()) for p in (who, *to)]
    return sealed.seal_mail(who.sign, boxes, message)


def test_sealed_mail_is_read_by_the_people_addressed_and_by_nobody_else(c):
    add(c)
    n = mail.send(c, c.asha.id, ["ben"], "", "", [], letter(c, c.asha, c.ben))
    assert mail.box(c, c.ben.id)[0]["subject"] == "Sealed message" and mail.box(c, c.ben.id)[0]["sealed"] is True
    m = mail.read(c, c.ben.id, n)
    assert m["files"] == [] and "sealed" in m["text"]
    sender = (c.asha.sign.alg, c.asha.sign.public_key())
    assert sealed.open_mail(c.ben.box, m["sealed"], sender) == LETTER
    assert sealed.open_mail(c.asha.box, mail.read(c, c.asha.id, n)["sealed"], sender) == LETTER       # what I sent
    with pytest.raises(PQError, match="not sealed for these keys"):
        sealed.open_mail(Recipient(seed=b"x" * 64), m["sealed"], sender)
    with pytest.raises(PQError, match="not signed by the person"):
        sealed.open_mail(c.ben.box, m["sealed"], (c.ben.sign.alg, c.ben.sign.public_key()))
    assert b"Terms" not in base64.b64decode(m["sealed"]["content_b64"])
    assert mail.mine(c, c.ben.id)["messages"][0]["sealed"]["content_b64"]            # a person's own copy of their data has it too
    [(detail,)] = c.db.q("SELECT detail FROM events WHERE kind='mail.sent'")
    assert json.loads(detail)["sealed"] is True and "mail.blocked" not in kinds(c) and c.verify_log()


@pytest.mark.parametrize("part", ["content_b64", "keys", "signature"])
def test_a_sealed_message_changed_on_its_way_is_refused(c, part):
    s = letter(c, c.asha, c.ben)
    if part == "content_b64":
        data = base64.b64decode(s[part])
        s[part] = base64.b64encode(data[:-1] + bytes([data[-1] ^ 1])).decode()
    elif part == "keys":
        s[part][key_id(c.ben.box.alg, c.ben.box.public_key()).hex()]["nonce"] = "00" * 12
    else:
        s[part] = "00" * 4627
    with pytest.raises(PQError, match="not signed"):
        sealed.open_mail(c.ben.box, s, (c.asha.sign.alg, c.asha.sign.public_key()))
    with pytest.raises(ValueError, match="key of yours"):
        mail.send(c, c.asha.id, ["ben"], "", "", [], s)


def test_sealed_mail_the_server_does_not_take(c):
    with pytest.raises(ValueError, match="Ben could not open"):
        mail.send(c, c.asha.id, ["ben"], "", "", [], letter(c, c.asha))
    with pytest.raises(ValueError, match="key of yours"):
        mail.send(c, c.asha.id, ["ben"], "", "", [], letter(c, c.ben, c.asha))        # signed by somebody else
    c.set_policy(POLICY)
    with pytest.raises(ValueError, match="switched off"):
        mail.send(c, c.asha.id, ["ben"], "", "", [], letter(c, c.asha, c.ben))
    assert not c.db.q("SELECT 1 FROM mails")


def test_the_browser_and_the_program_read_each_other_s_sealed_mail(c):
    given = {"sign": (bytes([1]) * 32).hex(), "box": (bytes([1]) * 64).hex(), "ben": c.ben.box.public_key().hex(), "letter": LETTER | {"text": "Grüße, ₹ 5"}}
    mine = "const keys = await Keys.from({sign: unhex(given.sign), box: unhex(given.box)});"
    s = js(mine + "return await Keys.sealMail(keys, [unhex(given.ben)], given.letter);", given)
    assert sealed.open_mail(c.ben.box, s, (c.asha.sign.alg, c.asha.sign.public_key())) == given["letter"]
    assert mail.send(c, c.asha.id, ["ben"], "", "", [], s)
    back = letter(c, c.ben, c.asha)
    open_ = mine + "return await Keys.openMail(keys, given.sent, unhex(given.sender));"
    more = given | {"sent": back, "sender": c.ben.sign.public_key().hex()}
    assert js(open_, more) == LETTER
    assert "not signed" in js(open_, more | {"sender": c.asha.sign.public_key().hex()})["error"]
    assert "not signed" in js(open_, more | {"sent": back | {"signature": "00" * 4627}})["error"]
    assert "not sealed" in js(open_, more | {"box": "05" * 64})["error"]


def test_the_browser_puts_the_halves_together(c):
    add(c)
    n = c.asha.ask("SEAL")
    cosign(c)
    turn(c)
    got = keyrequests.release(c, c.asha.id, n, 1)
    given = {"sign": (bytes([1]) * 32).hex(), "box": (bytes([1]) * 64).hex(), "got": got}
    code = ("const keys = await Keys.from({sign: unhex(given.sign), box: unhex(given.box)}), g = given.got;"
            "return new TextDecoder().decode(await Keys.join(keys, g.receipt, await Keys.open(keys, g.receipt, g.sealed), g.halves));")
    assert js(code, given) == TEXT
    assert "do not open" in js(code, given | {"got": got | {"halves": []}})["error"]


# --- the whole way ---
def test_from_the_owner_s_computer_to_the_reader_s_over_http(dbpath, tmp_path, monkeypatch, capsys):  # noqa: F811
    import leaktrace.cli as cli
    c = Central(dbpath, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY | {"sealed": True})
    srv = make_server(c, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", ADMIN)
        (tmp_path / "plan.txt").write_text(TEXT)
        go = ["add", "plan.txt", "--server", url, "--doc", "SEAL", "--role", "finance", "--sealed"]
        with pytest.raises(SystemExit, match="leaktrace trust"):
            main(go)
        assert main(["cosign", "--server", url, "--register"]) == 0
        cli._draw(cli.argparse.Namespace(server=url, keys="leaktrace-witness", name="w1"))
        assert main(["trust", "--server", url]) == 0 and main(go) == 0
        assert main(["add", "plan.txt", "--server", url, "--doc", "OPEN", "--role", "finance"]) == 0
        tokens = {}
        for name in ("Asha", "Ben"):
            tokens[name] = c.issue_user_token(c.create_account(name, "finance"))
            agree(url, tokens[name])
        monkeypatch.setattr(fetch, "pause", lambda s: main(["cosign", "--server", url]))
        for name in tokens:
            monkeypatch.setenv("LEAKTRACE_TOKEN", tokens[name])
            assert main(["keys", "--server", url, "--keys", name]) == 0
        assert main(["open", "--server", url, "--doc", "SEAL", "--keys", "Ben", "--out", "got.txt"]) == 0
        assert (tmp_path / "got.txt").read_text() == TEXT
        assert "sealed" in http(url, tokens["Ben"], "GET", "/files/SEAL")[1]["error"]
        # Ben writes to Asha; the server sees neither subject, text nor file
        capsys.readouterr()
        assert main(["mail", "--server", url, "--to", "asha", "--subject", "Terms", "--text", "Only for you", "--file", "got.txt", "--seal", "--keys", "Ben"]) == 0
        out, err = capsys.readouterr()
        assert "sealed" in out and "First time with asha@" in err
        n = str(mail.box(c, 1)[0]["id"])
        monkeypatch.setenv("LEAKTRACE_TOKEN", tokens["Asha"])
        assert main(["mail", "--server", url, "--read", n, "--keys", "Asha", "--save", "in"]) == 0
        out = capsys.readouterr().out
        assert "Terms" in out and "Only for you" in out and (tmp_path / "in" / "got.txt").read_text() == TEXT
        with pytest.raises(SystemExit, match="--keys"):
            main(["mail", "--server", url, "--read", n])
        # a new key for somebody this computer knows is not used without a word
        known = json.loads((tmp_path / "Asha" / "people.json").read_text())
        (tmp_path / "Asha" / "people.json").write_text(json.dumps({a: ["00" * 48] for a in known}))
        with pytest.raises(SystemExit, match="has a new key"):
            main(["mail", "--server", url, "--read", n, "--keys", "Asha"])
        with pytest.raises(SystemExit, match="no such key"):
            main(["keys", "--server", url, "--keys", "Asha", "--accept", "ab"])
        key = json.loads((tmp_path / "Asha" / "new-key.json").read_text())["key"]
        assert main(["keys", "--server", url, "--keys", "Asha", "--accept", key[:16]]) == 0
        assert main(["mail", "--server", url, "--read", n, "--keys", "Asha"]) == 0
    finally:
        srv.shutdown()
        srv.server_close()
