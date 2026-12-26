"""Counted comparisons (looks.py): whoever compares many files cannot hide how many, and the rule gets stricter with every one."""
import base64
import io
import json
import random
import zipfile
from dataclasses import replace
from fractions import Fraction
from math import comb

import pytest
from test_central import DIST, LOGK, W1, W2, dbpath  # noqa: F401
from test_personal import DIFFER, ID, c, from_the_second, give, mix, results, turn  # noqa: F401
from test_wording import report

from leaktrace import accusation, looks, package, personal, verify
from leaktrace.accusation import P_ONE, SCALE, AccusationError, Parameters, by_chance, params_from, params_json, passes, stage, whole_bound
from leaktrace.central import CentralError
from leaktrace.verify import FAILED, OPEN, PASSED

HALF = P_ONE // 2
KEY = (W1.alg, W1.public_key())


def test_the_stages_and_the_whole_error_as_the_proof_counts_them():
    assert [stage(n) for n in (1, 10, 11, 110, 111, 1110, 1111, 11110, 11111)] == [None, None, 0, 0, 1, 1, 2, 2, 3]
    with pytest.raises(AccusationError, match="counted from 1"):
        stage(0)
    for dealers in (1, 3, 5):
        for places in (32, 83, 160, 2000 // dealers):
            p = personal.rule(b"d", places * dealers, dealers)
            assert .9e-3 < whole_bound(replace(p, threshold=SCALE * places), 100) + 5e-4 * (dealers == 1) + (dealers > 1) * 9e-4 and whole_bound(p, 100) <= looks.RATE
    p, sizes = personal.rule(b"d", 40), (200, 2 * 100 * 99, 2 * 100 * comb(99, 2))
    first = sum(Fraction(10 * s, o) for s, o in zip(sizes, (4_000_000, *p.odds)))
    later = sum(Fraction(100 * 10 ** i * s, o * 16 ** i) for i in range(60) for s, o in zip(sizes, p.later))
    assert first + later <= Fraction(1, 1000) and abs(float(later) - (whole_bound(p, 100) - accusation.false_accusation_bound(p, 2000) - accusation.group_bound(p, 100, 10))) < 1e-12


def test_a_later_file_has_to_fit_better():
    p, rng = personal.rule(b"d", 60), random.Random(4)
    bits = [rng.randrange(2) for _ in range(60)]
    most = []
    for look in (1, 11, 111, 1111, 10 ** 9):
        wrong = next(k for k in range(61) if not passes(p, 0, bits, [1 - b if i < k else b for i, b in enumerate(bits)], look)) - 1
        most.append(wrong)
        if look > 10:           # exactly the rule of the proof: so many mismatches come by chance at most once in the odds
            tail = sum(comb(60, i) for i in range(wrong + 1))
            assert p.at(look)[0] * tail <= 2 ** 60 < p.at(look)[0] * (tail + comb(60, wrong + 1))
    assert most == sorted(most, reverse=True) and most[0] > most[-1] >= 0
    assert passes(p, 0, bits, [None if i < 20 else b for i, b in enumerate(bits)], 1111) and not passes(p, 0, bits, [None] * 60, 11)
    old = replace(p, later=())
    with pytest.raises(AccusationError, match="covers 10 files"):
        passes(old, 0, bits, bits, 11)
    with pytest.raises(AccusationError, match="fixed number"):
        whole_bound(old, 100)
    assert params_from(json.loads(json.dumps(params_json(p)))) == p and p.commitment() != old.commitment()
    for bad in ({"later": p.later[:1]}, {"later": (0, 1, 1)}, {"later": (2 ** 64, 1, 1)}):
        with pytest.raises(AccusationError, match="later files"):
            replace(p, **bad)


def test_by_chance_counts_exactly():
    for k in range(9):
        for s in range(k + 1):
            for odds in (1, 2, 3, 7, 40, 256):
                assert by_chance(k, s, odds) == (odds * sum(comb(k, i) for i in range(s + 1)) > 2 ** k)


def test_a_chain_of_numbers_shows_a_gap_a_swap_and_a_stranger():
    p, chain = personal.rule(b"PLAN", 40), []
    for n in range(4):
        look, salt = looks.take(W1, b"PLAN", p.commitment(), "01" * 20, chain[-1] if chain else None, 100 + n)
        assert looks.look_from(json.loads(json.dumps(look.json()))) == look and look.reading == looks.reading_hash("01" * 20, salt)
        chain.append(look)
    good = lambda x: looks.check(x, KEY, b"PLAN", p.commitment())
    good(chain)
    good(chain[:2])
    assert len({x.reading for x in chain}) == 4                         # the same reading, but nobody can tell from the log
    for shown, why in ((chain[1:], "comparison 1 is missing"), (chain[:1] + chain[2:], "comparison 2 is missing"), ([], "no comparison"),
                       (chain[:1] + [replace(chain[1], at=5)], "not signed"), (chain[:1] + [replace(chain[2], number=2)], "not signed"),
                       ([looks.take(W1, b"PLAN", p.commitment(), "", None, 1)[0], chain[1]], "not signed by this witness as the one after")):
        with pytest.raises(AccusationError, match=why):
            good(shown)
    for args in ((W2.alg, W2.public_key()), b"PLAN", p.commitment()), (KEY, b"LIST", p.commitment()), (KEY, b"PLAN", bytes(48)):
        with pytest.raises(AccusationError):
            looks.check(chain, *args)
    for bad in ({"number": 0}, {"number": "1"}, {"at": -1}, {"number": True}):
        with pytest.raises(ValueError):
            looks.look_from(chain[0].json() | bad)


def numbers(c, doc="PLAN"):
    return [d["look"]["number"] for _, d in personal.counted(c, doc).values()]


def test_the_search_goes_on_after_ten_files_and_still_finds_the_right_copy(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    files, rng = [give(c, p) for p in c.people], random.Random(2)
    for n in range(12):                                                 # twelve files with the wordings by chance: nobody's
        n = personal.compare(c, None, "PLAN", report(40).encode() + b" " * n, f"site {n}")["copy"]
        c.db.q("UPDATE personal_copies SET found=? WHERE id=?", ("".join(rng.choice("01") for _ in range(40)), n))
    turn(c)
    personal.compare(c, None, "PLAN", files[1], "the leak")
    turn(c)
    assert results(c) == {"Asha": "does not fit", "Ben": "fits", "Chitra": "does not fit"} and numbers(c) == list(range(1, 14))
    [d] = personal.overview(c)["documents"]
    assert d["copies"][0]["number"] == d["compared"] == 13 and not any(p["result"] == "fits" for x in d["copies"][1:] for p in x["people"]) and c.verify_log()
    personal.compare(c, None, "PLAN", files[1] + b"\n", "the same words in another file")
    turn(c)
    assert len(numbers(c)) == 13                                        # the same reading is not a new try


def test_there_is_no_result_before_the_number_is_in_a_log_the_witness_signed(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    ben = give(c, c.people[1])
    personal.compare(c, None, "PLAN", ben, "found")
    once = lambda change=lambda b: b: personal.witness_turn(W1, ID(W1), c.w, c.state, lambda s: None, lambda b: personal._witness(c, change(b)))
    assert once() == 1 and numbers(c) == [1] and results(c) == {"Ben": "waiting"}
    assert once() == 0 and results(c) == {"Ben": "waiting"}             # the log holds it, but this witness has not signed that state yet
    turn(c)
    assert results(c) == {"Ben": "fits"}


def test_a_server_that_drops_a_number_only_harms_itself(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    give(c, c.people[1])
    n = personal.compare(c, None, "PLAN", report(40).encode(), "a")["copy"]
    dropped = lambda b: personal.witness_turn(W1, ID(W1), c.w, c.state, lambda s: None, lambda b: {} if b["want"] == "look" else personal._witness(c, b))
    dropped(None)
    assert numbers(c) == [] and [k["look"]["number"] for k in c.state["looks"]["PLAN"]] == [1]
    c.db.q("UPDATE personal_copies SET found=? WHERE id=?", ("01" * 20, n))       # and shows the witness another file as if it were the first
    with pytest.raises(CentralError, match="next number"):
        turn(c)                                                                   # that one is number 2, so the log would show the gap
    assert results(c) == {"Ben": "waiting"}


def test_the_server_takes_a_number_only_for_the_right_copy_rule_and_witness(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    c.register_document("LIST", "List", report(40, 9), roles=["finance"])
    personal.switch_on(c, "LIST", list(range(40)), [])
    copy = personal.compare(c, None, "PLAN", report(40).encode(), "a")["copy"]
    found = c.db.q("SELECT found FROM personal_copies")[0][0]
    rule = params_from(personal._load(c, "PLAN")["params"]).commitment()

    def offer(signer=W1, doc=b"PLAN", rule=rule, text=found, before=None, **more):
        look, salt = looks.take(signer, doc, rule, text, before, 5)
        return personal._count(c, {"look": look.json(), "salt": salt.hex(), "found": text, "copy": copy} | more, {"PLAN": 0, "LIST": 0}, KEY)
    first = looks.take(W1, b"PLAN", rule, "", None, 4)[0]
    for wrong, why in (({"signer": W2}, "belong to this copy"), ({"doc": b"LIST"}, "belong to this copy"), ({"text": "1" * 40}, "belong to this copy"), ({"copy": 99}, "belong to this copy"),
                       ({"salt": "00"}, "belong to this copy"), ({"rule": bytes(48)}, "another rule"), ({"before": first}, "next number")):
        with pytest.raises(CentralError, match=why):
            offer(**wrong)
    assert offer() == offer() == {"kept": True} and numbers(c) == [1]


def test_a_document_from_before_keeps_its_rule_for_ten_files(c, monkeypatch):
    monkeypatch.setattr(personal, "LATER", {1: ()})
    odds = accusation.odds_for(100, 10, 5e-4)
    monkeypatch.setattr(personal, "EARLY", {1: (4_000_000, *odds)})
    personal.switch_on(c, "PLAN", list(range(40)), [])
    assert "later" not in personal._load(c, "PLAN")["params"]
    ben = give(c, c.people[1])
    for n in range(9):
        personal.compare(c, None, "PLAN", report(40).encode() + b" " * n, str(n))
    personal.compare(c, None, "PLAN", ben, "found")
    turn(c)
    assert results(c) == {"Ben": "fits"} and numbers(c) == [] and personal.overview(c)["documents"][0]["most_copies"] == 10
    with pytest.raises(CentralError, match="10 files were compared"):
        personal.compare(c, None, "PLAN", b"one more " + ben, "x")
    rule, tries = personal._load(c, "PLAN")["params"], lambda n: f"{random.Random(n).getrandbits(40):040b}"
    c.state["drawn"]["1/0"].pop("used")
    with pytest.raises(AccusationError, match="compares no more"):
        for n in range(11):
            personal.witness_turn(W1, ID(W1), c.w, c.state, lambda s: None, lambda b, n=n: {"draws": [], "compare": [{"copy": 1, "draw": 1, "segment": 0, "params": rule, "found": tries(n)}]}
                                  if b["want"] == "work" else {})


# --- what somebody outside can check ---
def packed(c, kind="personal.fits", **more):
    f = c.db.q("SELECT idx FROM events WHERE kind=? ORDER BY idx", (kind,))[0][0]
    return base64.b64decode(package.make(c, 1, finding=f, **more)["content_b64"])


def points(c, data, trust=None):
    r = verify.check(data, trust or c.trust(), None, 1, now=c.clock())
    return {p["check"]: (p["result"], p["why"]) for p in r["checks"]}, r


def changed(data, name, fn):
    """The package with one part changed and the list of parts brought in line, as somebody who cheats would do it."""
    import hashlib
    parts = {n: zipfile.ZipFile(io.BytesIO(data)).read(n) for n in zipfile.ZipFile(io.BytesIO(data)).namelist()}
    parts[name] = fn(parts[name])
    m = json.loads(parts["manifest.json"])
    m["parts"] = {n: hashlib.sha384(b).hexdigest() for n, b in parts.items() if n != "manifest.json"}
    parts["manifest.json"], out = json.dumps(m).encode(), io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, b in parts.items():
            z.writestr(n, b)
    return out.getvalue()


COUNTED, MEETS = "Every comparison is counted", "The match meets the rule"


def test_an_outsider_sees_every_try_and_recalculates_the_match(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    files = [give(c, p) for p in c.people]
    for n, text in enumerate((report(40), report(39))):
        personal.compare(c, None, "PLAN", text.encode(), f"try {n}")
    personal.compare(c, None, "PLAN", files[1], "the leak")
    turn(c)
    data = packed(c)
    got, r = points(c, data)
    assert got[COUNTED][0] == PASSED and "comparison 3 for this document; 2 came before it" in got[COUNTED][1]
    assert got[MEETS][0] == PASSED and "Ben" in got[MEETS][1] and "40 of 40 places agree" in got[MEETS][1] and "1 of 1,000 documents" in got[MEETS][1]
    assert got["Every entry is in the log"][0] == PASSED and "It does not show who leaked it" in verify.text(r) and "given to Ben" in verify.text(r)
    assert b"try 0" not in b"".join(zipfile.ZipFile(io.BytesIO(data)).read(n) for n in zipfile.ZipFile(io.BytesIO(data)).namelist())      # the others' places are not shown
    match = lambda fn: lambda b: json.dumps(fn(json.loads(b))).encode()
    line = lambda keep: lambda b: b"\n".join(x for x in b.splitlines() if keep(json.loads(x)))
    # a try left out, an answer for another file, a draw nobody signed for, somebody else's receipt
    got, _ = points(c, changed(data, "entries.jsonl", line(lambda e: e["kind"] != "personal.look" or e["detail"]["look"]["number"] != 2)))
    assert got[COUNTED] == (FAILED, "comparison 2 is missing: the next one shown has the number 3") and got[MEETS][0] == FAILED
    flip = lambda s: ("1" if s[0] == "0" else "0") + s[1:]
    got, _ = points(c, changed(data, "personal/match.json", match(lambda m: m | {"reading": flip(m["reading"])})))
    assert got[COUNTED] == (FAILED, "the witness gave no number to this wording")
    for fn, why in ((lambda m: m["named"][0]["parts"][0].update(bits=flip(m["named"][0]["parts"][0]["bits"])), "not the one that entry"),
                    (lambda m: m["named"][0].update(release=min(int(e["idx"]) for e in map(json.loads, zipfile.ZipFile(io.BytesIO(data)).read("entries.jsonl").splitlines()) if e["kind"] == "document.released")), "not the one that entry"),
                    (lambda m: m.update(named=[]), "names no copy"), (lambda m: m.update(sha384="00" * 48), "does not say that this file was compared")):
        got, _ = points(c, changed(data, "personal/match.json", match(lambda m, fn=fn: fn(m) or m)))
        assert got[MEETS][0] == FAILED and why in got[MEETS][1], (why, got[MEETS])
    # without the witness's key nobody can say how many tries there were
    got, _ = points(c, data, c.trust() | {"witnesses": []})
    assert got[COUNTED][0] == OPEN and got[MEETS][0] == OPEN


def test_a_fit_that_is_good_enough_for_the_first_file_is_not_for_a_late_one(c):
    personal.switch_on(c, "PLAN", list(range(40)), [])
    give(c, c.people[1])
    rule, kept = params_from(personal._load(c, "PLAN")["params"]), c.state["drawn"]["1/0"]
    slips = next(k for k in range(40) if not passes(rule, 0, [0] * 40, [1] * k + [0] * (40 - k), 1111))
    text = "".join("10"[int(b)] if i < slips else b for i, b in enumerate(kept["bits"]))
    assert passes(rule, 0, list(map(int, kept["bits"])), list(map(int, text)), 1)
    before = None
    for n in range(1110):                                               # as if this witness had compared so many files already
        before = looks.Look(b"PLAN", rule.commitment(), n + 1, bytes(48), before.digest() if before else b"", ID(W1), 1, b"")
    c.state["looks"] = {"PLAN": [{"look": before.json(), "salt": "", "found": "earlier"}]}
    copy = personal.compare(c, None, "PLAN", report(40).encode(), "late")["copy"]
    sent = []
    task = {"copy": copy, "draw": 1, "segment": 0, "params": personal._load(c, "PLAN")["params"], "found": text}
    personal.witness_turn(W1, ID(W1), c.w, c.state, lambda s: None, lambda b: sent.append(b) or {"draws": [], "compare": [task]})
    look = looks.look_from(sent[-1]["look"])
    assert look.number == 1111
    c.log.append(look.entry())
    head = c.w.latest
    size = c.log.size
    c.w.latest = replace(head, tree_size=size, root=c.log.root(size))
    shown = {"index": size - 1, "proof": [p.hex() for p in c.log.inclusion_proof(size - 1, size)]}
    personal.witness_turn(W1, ID(W1), c.w, c.state, lambda s: None, lambda b: sent.append(b) or {"draws": [], "compare": [task | {"look": shown}]})
    assert sent[-1]["want"] == "compared" and sent[-1]["opened"] is None and "used" not in c.state["drawn"]["1/0"]


def test_a_group_can_be_checked_outside_and_its_draws_stay_closed(c):
    mix(c, "MEMO", personal.PAIR, (0, 2), from_the_second(30), draws=DIFFER)
    turn(c)
    turn(c)                                                             # groups come after everybody was compared alone
    data = packed(c, "personal.together")
    got, _ = points(c, data)
    assert got[COUNTED][0] == PASSED and got[MEETS][0] == PASSED and "each explains places that the others cannot" in got[MEETS][1] and "Asha" in got[MEETS][1] and "Chitra" in got[MEETS][1]
    m = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("personal/match.json"))
    assert not m["named"] and not any(d["bits"] in json.dumps(m) for d in c.state["drawn"].values())
    ben = next(json.loads(x)["idx"] for x in zipfile.ZipFile(io.BytesIO(data)).read("entries.jsonl").splitlines() if json.loads(x)["kind"] == "release.person" and json.loads(x)["account_id"] == c.people[1].id) - 1
    match = lambda fn: lambda b: json.dumps(fn(json.loads(b))).encode()
    for fn, why in ((lambda m: m["group"]["releases"].__setitem__(0, ben), "not the ones shown"), (lambda m: m["group"]["said"].update(alike=80), "did not sign"), (lambda m: m["group"]["said"].update(own=[60, 60]), "did not sign"), (lambda m: m["group"].update(releases=m["group"]["releases"][:1]), "not the ones shown")):
        got, _ = points(c, changed(data, "personal/match.json", match(lambda m, fn=fn: fn(m) or m)))
        assert got[MEETS][0] == FAILED and why in got[MEETS][1], got[MEETS]
