"""EXPERIMENTAL personal copies (personal.py): drawn by witnesses, put together by the person, compared after a leak."""
import base64
import json
import random
import threading
from dataclasses import replace

import pytest
from test_central import ADMIN, DIST, LOGK, POLICY, W1, W2, agree, dbpath  # noqa: F401 (dbpath is a fixture)
from test_keyrequests import Person, cosign, kinds
from test_mail import Clock, http
from test_wording import report

from leaktrace import accusation, embedding, fetch, keyrequests, personal, workspaces
from leaktrace.accusation import AccusationError
from leaktrace.central import AccessDenied, Central, CentralError, make_server
from leaktrace.cli import main
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, key_id
from leaktrace.witness import Witness

DIFFER = 1               # with these draws the first and the third person differ at 60 places or more, so that neither has to fit alone
W3 = MLDSASigner(seed=b"3" * 32)
ID = lambda w: key_id(w.alg, w.public_key())


@pytest.fixture
def c(dbpath, monkeypatch):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    monkeypatch.setattr(personal.time, "time", c.clock)
    monkeypatch.setattr(embedding.secrets, "randbelow", random.Random(11).randrange)       # the same draws in every run: what is promised holds in 995 of 1,000 cases, not always
    c.set_policy(POLICY | {"personal_copies": True})
    c.draw_from = lambda seed: monkeypatch.setattr(embedding.secrets, "randbelow", random.Random(seed).randrange)
    c.people = [Person(c, name, "finance", n) for n, name in enumerate(("Asha", "Ben", "Chitra"), 1)]
    c.register_document("PLAN", "Plan", report(40), roles=["finance"])
    c.add_witness(W1.alg, W1.public_key(), "w1")
    c.w, c.state = Witness(W1, LOGK.public_key()), {}
    return c


def turn(c, w=W1, state=None, change=lambda b: b, witness=None):
    """What a witness that keeps running does: its work, a signature under the log, and its work again."""
    witness, done = witness or c.w, 0
    for _ in range(2):
        done += personal.witness_turn(w, ID(w), witness, c.state if state is None else state, lambda s: json.dumps(s),
                                      lambda b: personal.route(c, False, False, None, "POST", ["witness"], lambda: change(b), None))
        cosign(c, witness)
    return done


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
    assert turn(c) == 4                      # its number, and one answer for each person
    assert results(c) == {"Asha": "does not fit", "Ben": "fits", "Chitra": "does not fit"}
    opened = c.db.q("SELECT draw FROM personal_answers WHERE opened != ''")
    assert [c.db.q("SELECT account_id FROM personal_draws WHERE id=?", d)[0][0] for d in opened] == [c.people[1].id]   # the others stay closed
    assert kinds(c).count("personal.fits") == 1 and turn(c) == 0
    personal.compare(c, None, "PLAN", report(40).encode(), "the original")
    turn(c)
    assert results(c) == {"Asha": "does not fit", "Ben": "not compared", "Chitra": "does not fit"}      # Ben's draw is known now
    assert c.verify_log()


def test_a_draw_that_was_opened_is_never_used_against_anybody_again(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    ben = give(c, c.people[1])
    personal.compare(c, None, "PLAN", ben, "found")
    turn(c)
    [(opened,)] = c.db.q("SELECT opened FROM personal_answers")
    bits = json.loads(opened)["bits"]
    forged = ("0" if bits[0] == "1" else "1") + bits[1:]                  # a server that knows the draw now makes up a second file
    n = personal.compare(c, None, "PLAN", ben + b" ", "made up")["copy"]
    c.db.q("UPDATE personal_copies SET found=? WHERE id=?", (forged, n))
    turn(c)
    assert results(c) == {"Ben": "not compared"} and results(c, 1) == {"Ben": "fits"} and kinds(c).count("personal.fits") == 1
    c.db.q("DELETE FROM personal_answers")                                # asked again about the first file, it says the same as before
    c.db.q("DELETE FROM personal_fits")
    turn(c)
    assert results(c, 1) == {"Ben": "fits"} and results(c) == {"Ben": "not compared"}


def test_two_people_who_mix_their_copies_do_not_get_away_in_a_long_document(c):
    long = report(personal.TWO, 6)
    c.register_document("LONG", "Long", long, roles=["finance"])
    made = personal.switch_on(c, "LONG", list(range(personal.TWO)), [])
    assert made["leakers"] == 2 and made["one_of_two"] >= .995 and made["bound"] <= personal.RATE and personal.TWO == 160
    assert personal.switch_on(c, "PLAN", list(range(40)), [])["leakers"] == 1       # and a short one does not claim it
    copies = [give(c, p, doc="LONG").decode().split("\n\n") for p in c.people]
    rng = random.Random(8)
    mixed = "\n\n".join(rng.choice(two) for two in zip(copies[0], copies[2]))       # Asha and Chitra, sentence by sentence
    assert mixed.split("\n\n") not in copies
    personal.compare(c, None, "LONG", mixed.encode(), "found")
    turn(c)
    got = {p["name"]: p["result"] for d in personal.overview(c)["documents"] if d["doc_id"] == "LONG" for p in d["copies"][0]["people"]}
    assert "fits" in (got["Asha"], got["Chitra"]) and got["Ben"] == "does not fit"


def mix(c, doc, places, who, choose, seed=6, draws=None):
    """Everybody gets a copy of a document with so many places; some make one file out of theirs, sentence by sentence."""
    if draws:
        c.draw_from(draws)
    c.register_document(doc, doc.title(), report(places, seed), roles=["finance"])
    made = personal.switch_on(c, doc, list(range(places)), [])
    copies = [give(c, p, doc=doc).decode().split("\n\n") for p in c.people]
    mixed = "\n\n".join(choose([copies[i][k] for i in who]) for k in range(places))
    personal.compare(c, None, doc, mixed.encode(), "found")
    return made, mixed


def of(c, doc, copy=0):
    [d] = [d for d in personal.overview(c)["documents"] if d["doc_id"] == doc]
    return d["copies"][copy]


def from_the_second(places):
    """So many places from the second person where the two differ, everything else from the first: the best that two can do against the rule."""
    left = [places]

    def choose(said):
        left[0] -= said[0] != said[1]
        return said[1] if left[0] >= 0 else said[0]
    return choose


def fewest(said):
    return min(said, key=said.count)


def test_two_people_who_mix_a_short_text_are_reported_together(c):
    made, _ = mix(c, "MEMO", personal.PAIR, (0, 2), from_the_second(30), draws=DIFFER)
    assert made["leakers"] == 2 and "one_of_two" not in made and made["bound"] <= personal.RATE
    turn(c)                                                               # everybody alone
    got = of(c, "MEMO")
    assert {p["result"] for p in got["people"]} == {"does not fit"} and got["together"]["waiting"] and not got["together"]["people"]
    assert turn(c) == 1                                                   # then two and three at a time
    got = of(c, "MEMO")
    assert [p["name"] for p in got["together"]["people"]] == ["Asha", "Chitra"] and got["together"]["slips"] == 0 and not got["together"]["waiting"]
    assert kinds(c).count("personal.together") == 2 and "personal.fits" not in kinds(c) and turn(c) == 0
    assert not c.db.q("SELECT 1 FROM personal_answers WHERE opened != ''")          # no draw was opened: one of the two may be innocent
    [(signed,)] = c.db.q("SELECT signed FROM personal_groups")
    body = json.loads(signed)
    assert personal.VERIFIERS[W1.alg](W1.public_key(), personal._signed(body), bytes.fromhex(body["signature"]))
    # a dishonest server knows something about these draws now, so they are not used for another file; a new draw is
    personal.compare(c, None, "MEMO", report(personal.PAIR, 6).encode(), "another")
    turn(c)
    assert {p["result"] for p in of(c, "MEMO")["people"]} == {"not compared"}
    late = Person(c, "Dora", "finance", 7)
    personal.compare(c, None, "MEMO", give(c, late, doc="MEMO"), "a third")
    turn(c)
    assert {p["name"]: p["result"] for p in of(c, "MEMO")["people"]} == {"Asha": "not compared", "Ben": "not compared", "Chitra": "not compared", "Dora": "fits"}
    sam = c.create_account("Sam", c.SOC_ROLE)
    assert [a["kind"] for a in c.soc_alerts(sam)].count("personal.together") == 2
    rows = [i for i, kind in c.db.q("SELECT idx, kind FROM events") if kind == "personal.together"]
    cosign(c)
    assert {workspaces.record(c, 1, i)["state"] for i in rows} == {"verified"}
    c.erase_account(c.people[0].id, now=True)
    assert [p["name"] for p in of(c, "MEMO", 2)["together"]["people"]] == ["", "Chitra"] and c.verify_log()


def test_three_people_who_mix_their_copies_are_reported_together(c):
    others = [Person(c, name, "finance", n) for n, name in enumerate(("Dora", "Emil"), 4)]
    c.people += others
    made, _ = mix(c, "BOOK", personal.THREE, (0, 1, 3), fewest)
    assert made["leakers"] == 3
    turn(c)
    turn(c)
    got = of(c, "BOOK")
    assert {p["result"] for p in got["people"]} == {"does not fit"}       # one by one, they get away with it
    assert [p["name"] for p in got["together"]["people"]] == ["Asha", "Ben", "Dora"]
    assert personal.THREE == 379 and personal.PAIR == 111


def test_nobody_innocent_is_named_beside_somebody_who_helps_the_accuser():
    """The helper's own copy, with just so many places changed that it does not fit alone: until 26 Dec 2026 that named somebody innocent beside them."""
    n, rule, rng = personal.PAIR, personal.rule(b"d", personal.PAIR), random.Random(5)
    drawn = {i: [rng.randrange(2) for _ in range(n)] for i in range(30)}
    drawn[1] = [b ^ (i < 50) for i, b in enumerate(drawn[0])]                         # an innocent person; the two copies differ at 50 places
    found = [b ^ (i < 25 or i >= n - 5) for i, b in enumerate(drawn[0])]
    assert not any(accusation.passes(rule, 0, d, found) for d in drawn.values())
    assert not accusation.by_chance(n - 50, 5, rule.odds[0])                          # what the old rule asked: 56 of the 61 places where both received the same
    assert not accusation.explained((30, 30), 5, rule.odds[0])                        # but at 5 of the helper's 30 mismatches the other one does not fit either
    assert accusation.together(rule, drawn, found) is None and accusation.together(replace(rule, each=False), drawn, found) is None


def test_a_document_from_before_the_stricter_rule_keeps_the_rule_that_its_log_holds():
    old = accusation.Parameters(b"PLAN", 2, (accusation.P_ONE // 2,) * 40, 28 * accusation.SCALE, bytes(32), odds=(2 ** 30, 2 ** 36), later=(10 ** 9, 2 ** 37, 2 ** 44))
    assert old.commitment().hex() == "1ac52d15b02c92702b81d382321095ddccdf8c2d29b4fd00e53012cb88434abf55e1024c469ea446af21bcd2b3b429c0"
    assert "each" not in accusation.params_json(old) and accusation.params_from(accusation.params_json(old)) == old
    new = replace(old, each=True)
    assert accusation.params_json(new)["each"] is True and accusation.params_from(accusation.params_json(new)) == new and new.commitment() != old.commitment()
    said = {"alike": 35, "slips": 0}
    assert accusation.meets(old, 1, 2, said) and not accusation.meets(new, 1, 2, said)          # without the places of everybody the new rule is not met
    assert accusation.meets(new, 1, 2, said | {"own": [30, 31]}) and not accusation.meets(new, 1, 2, said | {"own": [29, 40]})
    for bad in ([30], [30, 31, 32], [30, 41], [30, True], [30, "31"], "30", None):
        assert not accusation.meets(new, 1, 2, said | {"own": bad})
    with pytest.raises(AccusationError, match="needs groups"):
        replace(old, odds=(), later=(), each=True)


def test_a_text_that_nobody_received_is_reported_for_no_group(c):
    mix(c, "PLAIN", personal.THREE, (0,), lambda said: said[0])
    turn(c)
    assert {p["name"]: p["result"] for p in of(c, "PLAIN")["people"]} == {"Asha": "fits", "Ben": "does not fit", "Chitra": "does not fit"}
    assert turn(c) == 0 and not of(c, "PLAIN")["together"]["people"]      # somebody fits alone: no groups are tried
    personal.compare(c, None, "PLAIN", report(personal.THREE, 6).encode(), "the original")
    turn(c)
    assert turn(c) == 1
    got = of(c, "PLAIN")["together"]
    assert not got["people"] and not got["waiting"] and "personal.together" not in kinds(c)


def test_a_group_is_only_taken_from_the_witness_and_only_if_it_meets_the_rule(c):
    mix(c, "MEMO", personal.PAIR, (0, 2), from_the_second(30), draws=DIFFER)
    turn(c)
    draws = [n for (n,) in c.db.q("SELECT id FROM personal_draws ORDER BY id")]
    for change, why in ({"own": [29, 30]}, "rule"), ({"own": [60]}, "rule"), ({"own": None}, "rule"), ({"alike": -1}, "rule"), ({"slips": 9}, "rule"), ({"draws": draws[:1]}, "rule"), ({"draws": [draws[0]] * 2}, "rule"), ({"draws": [draws[0], 99]}, "rule"), ({"copy": 9}, "no such"):
        with pytest.raises(CentralError, match=why):
            turn(c, state=json.loads(json.dumps(c.state)), change=lambda b: personal_signed(b | change) if b["want"] == "together" else b)
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, state=json.loads(json.dumps(c.state)), change=lambda b: b | {"alike": 60} if b["want"] == "together" else b)
    assert not c.db.q("SELECT 1 FROM personal_groups")
    # the witness itself: no group rule that is weaker, and none for more than three
    rule = personal._load(c, "MEMO")["params"]
    box = c.people[0].box
    for weak in ({"odds": [10, rule["odds"][1]]}, {"odds": [*rule["odds"], 2 ** 60], "later": [*rule["later"], 2 ** 60]}, {"later": [rule["later"][0], 10, rule["later"][2]]}):
        work = {"draws": [{"draw": 7, "segment": 0, "kem_alg": box.alg, "kem_key": box.public_key().hex(), "params": rule | weak}], "compare": []}
        with pytest.raises(AccusationError, match="too weak"):
            personal.witness_turn(W1, ID(W1), c.w, {}, lambda s: None, lambda b: work)


def personal_signed(body):
    body = {k: v for k, v in body.items() if k != "signature"}
    return body | {"signature": W1.sign(personal._signed(body)).hex()}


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
    c._tx(lambda: c.records.change("recipient_keys", {"account_id": asha.id}, kem_key=spy.public_key()))   # the witness is shown another key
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
    rule = accusation.params_from(personal._load(c, "PLAN")["params"])
    work = lambda **w: lambda b: {"draws": [], "compare": []} | w
    asked = accusation.params_json(rule)
    weak = asked | {"threshold": rule.threshold // 2}
    draw = {"draw": 7, "segment": 0, "kem_alg": c.people[1].box.alg, "kem_key": c.people[1].box.public_key().hex()}
    ask = lambda state, answer: personal.witness_turn(W1, ID(W1), c.w, state, lambda s: None, answer)
    with pytest.raises(AccusationError, match="changed the rule"):
        ask(c.state, work(draws=[draw | {"params": weak}]))
    for bad in (weak, asked | {"later": [2] + asked["later"][1:]}, {k: v for k, v in asked.items() if k != "later"} | {"odds": [2, 2]}):
        with pytest.raises(AccusationError, match="too weak"):
            ask({}, work(draws=[draw | {"params": bad}]))
    # a server that tries file after file to find out a draw gets numbers and no answers, as long as the log does not hold the numbers
    said, rng = [], random.Random(5)
    for _ in range(12):
        found = "".join(rng.choice("01") for _ in range(40))
        ask(c.state, lambda b, f=found: said.append(b) or {"draws": [], "compare": [{"copy": 1, "draw": 1, "segment": 0, "params": asked, "found": f}]})
    assert [b["look"]["number"] for b in said if b["want"] == "look"] == list(range(1, 13)) and {b["want"] for b in said} == {"work", "look"}
    with pytest.raises(AccusationError, match="is in the log, but it is not"):
        ask(c.state, work(compare=[{"copy": 1, "draw": 1, "segment": 0, "params": asked, "found": found, "look": {"index": 1, "proof": []}}]))
    with pytest.raises(AccusationError, match="does not fit the document"):
        ask(c.state, work(compare=[{"copy": 1, "draw": 1, "segment": 0, "params": asked, "found": found + "0"}]))
    monkeypatch.setattr(personal, "RECEIPTS", 1)
    with pytest.raises(AccusationError, match="draws no more"):
        ask(c.state, work(draws=[draw | {"params": asked}]))


def test_answers_are_taken_from_the_right_witness_and_only_if_they_match_the_commitment(c):
    c.add_witness(W2.alg, W2.public_key(), "w2")
    personal.switch_on(c, "PLAN", list(range(40)), [])
    files = [give(c, p) for p in c.people[:2]]
    personal.compare(c, None, "PLAN", files[0], "found")
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, W3, {})
    with pytest.raises(AccessDenied, match="registered witness"):
        turn(c, change=lambda b: b if b["want"] == "work" else b | {"copy": b["copy"] + 1})            # changed after it was signed
    assert turn(c, W2, {}, witness=Witness(W2, LOGK.public_key())) == 0                                                                          # registered, but does not draw here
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
    give(c, c.people[0])
    with pytest.raises(CentralError, match="given out already"):
        personal.ask(c, c.people[1].id, "PLAN", ID(c.people[1].sign).hex())
    first = personal.compare(c, None, "PLAN", report(40).encode(), "a")
    assert personal.compare(c, None, "PLAN", report(40).encode(), "again") == first                       # the same file counts once
    for n in range(12):                                                                                    # but there is no limit to the files
        personal.compare(c, None, "PLAN", report(40).encode() + b" " * n, str(n))
    assert personal.overview(c)["documents"][0]["most_copies"] is None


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
        monkeypatch.setattr(fetch, "pause", lambda s: main(["cosign", "--server", url]))       # the witness's next round, while the person waits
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
        with pytest.raises(SystemExit, match="There is a new witness"):
            main(["open", "--server", url, "--doc", "PLAN", "--keys", "Asha", "--out", "again.txt"])
        assert not (tmp_path / "again.txt").exists()
        new = json.loads(known.with_name("new-key.json").read_text())["key"]
        assert main(["keys", "--server", url, "--keys", "Asha", "--accept", new[:16]]) == 0
        assert set(json.loads(known.read_text())) == {ID(W3).hex(), new}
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
