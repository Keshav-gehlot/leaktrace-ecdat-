"""EXPERIMENTAL personal copies (personal.py): drawn by witnesses, put together by the person, compared after a leak."""
import base64
import json
import random
import threading

import pytest
from test_central import ADMIN, DIST, LOGK, POLICY, W1, W2, agree, dbpath  # noqa: F401 (dbpath is a fixture)
from test_keyrequests import Person, cosign, kinds
from test_mail import Clock, http
from test_wording import report

from leaktrace import keyrequests, personal, workspaces
from leaktrace.accusation import AccusationError
from leaktrace.central import AccessDenied, Central, CentralError, make_server
from leaktrace.cli import main
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, key_id
from leaktrace.witness import Witness

W3 = MLDSASigner(seed=b"3" * 32)
ID = lambda w: key_id(w.alg, w.public_key())


@pytest.fixture
def c(dbpath, monkeypatch):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    monkeypatch.setattr(personal.time, "time", c.clock)
    c.set_policy(POLICY | {"personal_copies": True})
    c.people = [Person(c, name, "finance", n) for n, name in enumerate(("Asha", "Ben", "Chitra"), 1)]
    c.register_document("PLAN", "Plan", report(40), roles=["finance"])
    c.add_witness(W1.alg, W1.public_key(), "w1")
    c.w, c.state = Witness(W1, LOGK.public_key()), {}
    return c


def turn(c, w=W1, state=None, change=lambda b: b):
    return personal.witness_turn(w, ID(w), c.state if state is None else state, lambda s: json.dumps(s), lambda b: personal.route(c, False, False, None, "POST", ["witness"], lambda: change(b), None))


def give(c, who, draw=turn, session="s1", dealers=(W1,), doc="PLAN"):
    """One person's whole way to their copy, as `leaktrace open --keys` goes it."""
    key = key_id(who.sign.alg, who.sign.public_key()).hex()
    assert not personal.ask(c, who.id, doc, key)["ready"]
    draw(c)
    got = personal.ask(c, who.id, doc, key)
    _, shares, mark = personal.receive(got, doc, who.box, {ID(w).hex(): (w.alg, w.public_key()) for w in dealers})
    now = int(c.clock())
    ack = acknowledge(who.sign, doc.encode(), session.encode(), now, ID(DIST), who.box.alg, who.box.public_key(), mark)
    n = keyrequests.ask(c, who.id, doc, session, now, ack)["request"]
    cosign(c)
    return personal.finish(who.open(keyrequests.release(c, who.id, n, 1)), doc, shares)


def results(c, copy=0):
    return {p["name"]: p["result"] for p in personal.overview(c)["documents"][0]["copies"][copy]["people"]}


def test_a_leaked_copy_leads_to_the_person_who_received_it_and_to_nobody_else(c):
    assert personal.switch_on(c, "PLAN", list(range(40)), [])["bound"] <= personal.RATE
    files = [give(c, p) for p in c.people]
    assert len(set(files)) == 3 and all(f.decode() != report(40) for f in files)
    leaked = files[1].decode().upper().replace("\n\n", " ")          # copied, retyped in capitals, one paragraph
    assert personal.compare(c, None, "PLAN", leaked.encode(), "https://paste.example/1") == {"copy": 1, "read": 40, "of": 40}
    assert results(c) == dict.fromkeys(("Asha", "Ben", "Chitra"), "waiting")          # the server cannot tell alone
    assert turn(c) == 3
    assert results(c) == {"Asha": "does not fit", "Ben": "fits", "Chitra": "does not fit"}
    opened = c.db.q("SELECT draw FROM personal_answers WHERE opened != ''")
    assert [c.db.q("SELECT account_id FROM personal_draws WHERE id=?", d)[0][0] for d in opened] == [c.people[1].id]   # the others stay closed
    assert kinds(c).count("personal.fits") == 1 and turn(c) == 0
    personal.compare(c, None, "PLAN", report(40).encode(), "the original")
    turn(c)
    assert set(results(c).values()) == {"does not fit"}
    assert c.verify_log()


def test_two_people_who_mix_their_copies_do_not_get_away_in_a_long_document(c):
    long = report(personal.TWO, 6)
    c.register_document("LONG", "Long", long, roles=["finance"])
    made = personal.switch_on(c, "LONG", list(range(personal.TWO)), [])
    assert made["leakers"] == 2 and made["one_of_two"] >= .995 and made["bound"] <= personal.RATE
    assert personal.switch_on(c, "PLAN", list(range(40)), [])["leakers"] == 1       # and a short one does not claim it
    copies = [give(c, p, doc="LONG").decode().split("\n\n") for p in c.people]
    rng = random.Random(8)
    mixed = "\n\n".join(rng.choice(two) for two in zip(copies[0], copies[2]))       # Asha and Chitra, sentence by sentence
    assert mixed.split("\n\n") not in copies
    personal.compare(c, None, "LONG", mixed.encode(), "found")
    turn(c)
    got = {p["name"]: p["result"] for d in personal.overview(c)["documents"] if d["doc_id"] == "LONG" for p in d["copies"][0]["people"]}
    assert "fits" in (got["Asha"], got["Chitra"]) and got["Ben"] == "does not fit"


def test_three_witnesses_draw_and_one_of_them_cannot_steer_the_result(c):
    c.register_document("BIG", "Big", report(110, 4), roles=["finance"])
    for w in (W2, W3):
        c.add_witness(w.alg, w.public_key(), "")
    personal.switch_on(c, "BIG", list(range(110)), [], dealers=3)
    d = personal._load(c, "BIG")
    assert d["params"]["segments"] == 3 and d["params"]["faulty"] == 1 and d["params"]["places"] == 108
    who, key = c.people[0], ID(c.people[0].sign).hex()
    states = {w: {} for w in (W1, W2, W3)}
    personal.ask(c, who.id, "BIG", key)
    for w in (W1, W2):
        assert turn(c, w, states[w]) == 1
        assert not personal.ask(c, who.id, "BIG", key)["ready"]
    turn(c, W3, states[W3])
    got = personal.ask(c, who.id, "BIG", key)
    known = {ID(w).hex(): (w.alg, w.public_key()) for w in states}
    _, shares, mark = personal.receive(got, "BIG", who.box, known)
    now = int(c.clock())
    n = keyrequests.ask(c, who.id, "BIG", "s", now, acknowledge(who.sign, b"BIG", b"s", now, ID(DIST), who.box.alg, who.box.public_key(), mark))["request"]
    cosign(c)
    copy = personal.finish(who.open(keyrequests.release(c, who.id, n, 1)), "BIG", shares)
    personal.compare(c, None, "BIG", copy, "found")
    for w, now in ((W1, "waiting"), (W2, "waiting"), (W3, "fits")):
        turn(c, w, states[w])
        assert results(c) == {"Asha": now}


def test_what_is_refused_before_anything_is_logged(c):
    size = c.log.size
    for keep, own, dealers, why in ((range(20), [], 1, "too few"), (range(40), [], 3, "witnesses"), (range(40), [], 2, "witnesses")):
        with pytest.raises(CentralError, match=why):
            personal.switch_on(c, "PLAN", list(keep), own, dealers)
    c.set_policy(POLICY)
    notice = lambda: json.dumps(c.notice(c.people[0].id))
    assert "personal copies" not in notice()
    before = c.log.size
    with pytest.raises(CentralError, match="privacy settings"):
        personal.switch_on(c, "PLAN", list(range(40)), [])
    assert c.log.size == before and before - size <= 1 and not personal.on(c, "PLAN")
    c.set_policy(POLICY | {"personal_copies": True})
    assert "personal copies" in notice() and "not proof" in notice()
    personal.switch_on(c, "PLAN", list(range(40)), [])
    with pytest.raises(CentralError, match="already"):
        personal.switch_on(c, "PLAN", list(range(40)), [])


def test_such_a_document_is_never_given_out_without_a_personal_wording(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    asha, now = c.people[0], int(c.clock())
    with pytest.raises(CentralError, match="personal copies"):
        c.fetch_file(asha.id, "PLAN", "s")
    with pytest.raises(CentralError, match="personal copies"):
        c.fetch_signed(asha.id, "PLAN", "s", now, asha.ack(session="s"))
    with pytest.raises(CentralError, match="personal copies"):
        asha.ask()                                                      # signed, but not over a draw
    outsider = Person(c, "Dev", "sales", 9)
    with pytest.raises(AccessDenied):
        personal.ask(c, outsider.id, "PLAN", ID(outsider.sign).hex())
    with pytest.raises(CentralError, match="not enrolled for you"):
        personal.ask(c, asha.id, "PLAN", ID(c.people[1].sign).hex())
    assert "document.released" not in kinds(c)


def test_the_server_cannot_read_a_draw_or_pass_on_one_of_its_own(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    asha, key, spy = c.people[0], ID(c.people[0].sign).hex(), Recipient(seed=b"s" * 64)
    personal.ask(c, asha.id, "PLAN", key)
    c.db.q("UPDATE recipient_keys SET kem_key=? WHERE account_id=?", (spy.public_key(), asha.id))          # the witness is shown another key
    turn(c)
    got, known = personal.ask(c, asha.id, "PLAN", key), {ID(W1).hex(): (W1.alg, W1.public_key())}
    personal.receive(got, "PLAN", spy, known)                                                            # the server reads the draw …
    with pytest.raises(AccusationError, match="did not send this draw to your key"):
        personal.receive(got, "PLAN", asha.box, known)                                                   # … and the person's program notices
    with pytest.raises(AccusationError, match="did not send"):
        personal.receive(got, "PLAN", spy, {ID(W2).hex(): (W2.alg, W2.public_key())})                    # a witness this computer does not know


def test_a_witness_keeps_the_rule_and_the_limits_itself(c, monkeypatch):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    give(c, c.people[0])
    rule = personal._params(personal._load(c, "PLAN")["params"])
    work = lambda **w: lambda b: {"draws": [], "compare": []} | w
    weak = personal._params_json(rule) | {"threshold": rule.threshold // 2}
    draw = {"draw": 7, "segment": 0, "kem_alg": c.people[1].box.alg, "kem_key": c.people[1].box.public_key().hex()}
    ask = lambda state, answer: personal.witness_turn(W1, ID(W1), state, lambda s: None, answer)
    with pytest.raises(AccusationError, match="changed the rule"):
        ask(c.state, work(draws=[draw | {"params": weak}]))
    with pytest.raises(AccusationError, match="too weak"):
        ask({}, work(draws=[draw | {"params": weak}]))
    # a server that tries file after file to find out a draw
    guess, rng = [], random.Random(5)
    with pytest.raises(AccusationError, match="compares no more"):
        for _ in range(personal.COPIES + 1):
            found = "".join(rng.choice("01") for _ in range(40))
            ask(c.state, lambda b, f=found: (guess.append(b.get("opened")) or {}) if b["want"] == "compared" else
                {"draws": [], "compare": [{"copy": 1, "draw": 1, "segment": 0, "params": personal._params_json(rule), "found": f}]})
    assert guess.count(None) == len(guess)
    monkeypatch.setattr(personal, "RECEIPTS", 1)
    with pytest.raises(AccusationError, match="draws no more"):
        ask(c.state, work(draws=[draw | {"params": personal._params_json(rule)}]))


def test_answers_are_taken_from_the_right_witness_and_only_if_they_match_the_commitment(c):
    c.add_witness(W2.alg, W2.public_key(), "w2")
    personal.switch_on(c, "PLAN", list(range(40)), [])
    files = [give(c, p) for p in c.people[:2]]
    personal.compare(c, None, "PLAN", files[0], "found")
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, W3, {})
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, change=lambda b: b if b["want"] == "work" else b | {"draw": b["draw"] + 1})            # changed after it was signed
    assert turn(c, W2, {}) == 0                                                                          # registered, but does not draw here
    forged = {"want": "compared", "copy": 1, "draw": 2, "segment": 0, "witness": ID(W1).hex(), "at": int(c.clock()), "commitment": "",
              "opened": {"bits": "01" * 20, "salt": "00" * 32}}
    with pytest.raises(CentralError, match="committed"):
        personal._witness(c, forged | {"signature": W1.sign(personal._signed(forged)).hex()})          # even the witness cannot open another draw later
    c.clock.now += 4000
    monkey = {"want": "work", "witness": ID(W1).hex(), "at": int(c.clock()) - 4000}
    with pytest.raises(CentralError, match="clock"):
        personal._witness(c, monkey | {"signature": W1.sign(personal._signed(monkey)).hex()})
    assert set(results(c).values()) == {"waiting"}


def test_the_limits_that_the_error_bound_rests_on(c, monkeypatch):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    monkeypatch.setattr(personal, "RECEIPTS", 1)
    monkeypatch.setattr(personal, "COPIES", 1)
    give(c, c.people[0])
    with pytest.raises(CentralError, match="given out already"):
        personal.ask(c, c.people[1].id, "PLAN", ID(c.people[1].sign).hex())
    first = personal.compare(c, None, "PLAN", report(40).encode(), "a")
    assert personal.compare(c, None, "PLAN", report(40).encode(), "again") == first                       # the same file counts once
    with pytest.raises(CentralError, match="compared for this document already"):
        personal.compare(c, None, "PLAN", report(41).encode(), "b")


def test_records_erasure_and_the_team_s_view(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    files = [give(c, p) for p in c.people[:2]]
    personal.compare(c, None, "PLAN", files[0], "found")
    turn(c)
    cosign(c)
    rows = {r[2]: r[0] for r in c.db.q("SELECT idx, at, kind FROM events")}
    for kind in ("personal.rule", "personal.package", "personal.asked", "personal.compared", "personal.fits"):
        r = workspaces.record(c, 1, rows[kind])
        assert r["state"] == "verified", (kind, r)
    sam = c.create_account("Sam", c.SOC_ROLE)
    assert [a["kind"] for a in c.soc_alerts(sam)] == ["personal.fits"]
    assert c.files_for(c.people[0].id)[0]["personal"] and workspaces.documents(c)[0]["personal"]
    [(good,)] = c.db.q("SELECT detail FROM events WHERE idx=?", (rows["personal.rule"],))
    c.db.q("UPDATE events SET detail=? WHERE idx=?", (json.dumps({"places": 4, "dealers": [], "experimental": True}), rows["personal.rule"]))
    assert workspaces.record(c, 1, rows["personal.rule"])["state"] == "failed" and not c.verify_log()
    c.db.q("UPDATE events SET detail=? WHERE idx=?", (good, rows["personal.rule"]))
    c.erase_account(c.people[0].id, now=True)
    assert results(c) == {"Ben": "does not fit"} and c.verify_log()
    assert c.db.q("SELECT account_id FROM personal_draws ORDER BY id") == [(None,), (c.people[1].id,)]       # still counted, but nobody's
    c.clock.now += 86400 * 4000
    c.purge()
    assert c.db.q("SELECT COUNT(*) FROM personal_draws WHERE account_id IS NOT NULL")[0][0] == 0 and c.verify_log()
    assert c.db.q("SELECT source FROM personal_copies") == [("",)]


def test_from_the_console_to_a_match_over_http_and_the_command_line(dbpath, tmp_path, monkeypatch, capsys):  # noqa: F811
    c = Central(dbpath, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY | {"personal_copies": True})
    srv = make_server(c, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        c.register_document("PLAN", "Plan", report(40), roles=["finance"])
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", ADMIN)
        assert main(["cosign", "--server", url, "--register"]) == 0
        there = http(url, ADMIN, "POST", "/personal/PLAN/places", {})[1]
        assert len(there["places"]) == 40 and there["needed"] == personal.LEAST
        assert http(url, ADMIN, "POST", "/personal/PLAN", {"keep": [p["n"] for p in there["places"]]})[0] == 200
        tokens = {}
        for name in ("Asha", "Ben"):
            tokens[name] = c.issue_user_token(c.create_account(name, "finance"))
            agree(url, tokens[name])
        assert http(url, tokens["Asha"], "GET", "/personal")[0] == 403 and http(url, tokens["Asha"], "POST", "/personal/PLAN", {"keep": []})[0] == 403
        import leaktrace.cli as cli
        sleep = lambda s: main(["cosign", "--server", url])                 # the witness's next round, while the person waits
        plain = cli._open_personal
        monkeypatch.setattr(cli, "_open_personal", lambda *a: plain(*a, wait=sleep))
        for name in tokens:
            monkeypatch.setenv("LEAKTRACE_TOKEN", tokens[name])
            assert main(["keys", "--server", url, "--keys", name]) == 0
            assert main(["open", "--server", url, "--doc", "PLAN", "--keys", name, "--out", f"{name}.txt"]) == 0
        asha, ben = ((tmp_path / f"{n}.txt").read_bytes() for n in tokens)
        assert asha != ben and "trusted from now on" in capsys.readouterr().err
        sent = {"content_b64": base64.b64encode(ben).decode(), "source": "found on a forum"}
        assert http(url, ADMIN, "POST", "/personal/PLAN/compare", sent)[1]["read"] == 40
        assert main(["cosign", "--server", url]) == 0
        [copy] = http(url, ADMIN, "GET", "/personal")[1]["documents"][0]["copies"]
        assert {p["name"]: p["result"] for p in copy["people"]} == {"Asha": "does not fit", "Ben": "fits"}
        assert (tmp_path / "leaktrace-witness" / "w1.draws").exists() and b"PLAN" not in (tmp_path / "leaktrace-witness" / "w1.draws").read_bytes()
        # another witness than the one this computer has met
        known = tmp_path / "Asha" / "witnesses.json"
        known.write_text(json.dumps({ID(W3).hex(): {"alg": W3.alg, "public_key": W3.public_key().hex()}}))
        monkeypatch.setenv("LEAKTRACE_TOKEN", tokens["Asha"])
        with pytest.raises(SystemExit, match="does not know the witness"):
            main(["open", "--server", url, "--doc", "PLAN", "--keys", "Asha", "--out", "again.txt"])
        assert not (tmp_path / "again.txt").exists()
    finally:
        srv.shutdown()
        srv.server_close()


def test_wordings_of_the_owner_reach_the_copies(c):
    c.register_document("OWN", "Own", report(40, 7) + "\n\nThe north gate stays shut until the inspectors have left the grounds again.", roles=["finance"])
    own = [["stays shut", "remains closed"]]
    found = personal.suggest(c, "OWN", own)["places"]
    assert found[-1]["other"] == "remains closed" and len(found) == 41
    personal.switch_on(c, "OWN", [p["n"] for p in found][-32:], own)
    d = personal._release("OWN", personal._load(c, "OWN")["release"])
    assert d.skeleton.positions == 32 and b"stays shut" not in d.skeleton.data
