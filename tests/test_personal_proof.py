"""The statements in proofs/ are about words and counts. These tests compare them with what the program does."""
import importlib.util
import random
import re
import shutil
from itertools import product
from math import comb
from pathlib import Path

import pytest

from leaktrace import accusation, personal
from leaktrace.accusation import P_ONE, SCALE, AccusationError, Parameters, _exact, by_chance, false_accusation_bound, group_bound, odds_for, parameters, score, together

ROOT = Path(__file__).resolve().parent.parent
HALF = P_ONE // 2
_spec = importlib.util.spec_from_file_location("personal_proof", ROOT / "scripts" / "personal_proof.py")
proof = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proof)
_spec = importlib.util.spec_from_file_location("beside_experiment", ROOT / "scripts" / "beside_experiment.py")
beside = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(beside)


def stat(y, group):
    """`stat` of proofs/PersonalCopies.v, word for word: (places all of them received alike and that can be read, fits minus slips)."""
    k = e = 0
    for i, v in enumerate(y):
        got = {x[i] for x in group}
        if v is not None and len(got) == 1:
            k, e = k + 1, e + (1 if got == {v} else -1)
    return k, e


def test_the_proof_is_about_the_limits_that_the_program_uses():
    assert (ROOT / "proofs" / "Limits.v").read_text(encoding="utf-8") == proof.limits_v()
    text, found, named = ((ROOT / "proofs" / f"{f}.v").read_text(encoding="utf-8") for f in ("Numbers", "Found", "Named"))
    assert (personal.PAIR, personal.TWO, personal.THREE) == tuple(int(re.search(rf"{t}\b.*?\((\d+) <= n", text + found, re.S)[1]) for t in ("Theorem two_always", "Theorem two_named", "Theorem three_always"))
    assert (personal.RECEIPTS, accusation.FIRST, personal.MOST, personal.LEAST) == (100, 10, 2000, 32) and "size ones_ <= 100" in text and "reply ends report looks 0 [] x)" in text
    assert [int(re.search(rf"Definition D{w} := (\d+)", text)[1]) for w in (1, 3, 5)] == [personal.EARLY[w][0] for w in (1, 3, 5)]
    assert [f.count("Print Assumptions") for f in (text, named, found)] == [6, 1, 2]
    assert not re.search(r"\b(Admitted|admit|Axiom|Parameter|Conjecture)\b", text + found + named + (ROOT / "proofs" / "PersonalCopies.v").read_text(encoding="utf-8"))


def unexplained(y, others):
    """`unexplained` of proofs/Named.v: only the places where all the others received something else than the file says."""
    return [v if v is not None and all(x[i] != v for x in others) else None for i, v in enumerate(y)]


def test_the_program_scores_as_the_proof_says():
    rng = random.Random(1)
    for _ in range(200):
        n = rng.randrange(1, 40)
        y, xs = [rng.choice((0, 1, None)) for _ in range(n)], [[rng.randrange(2) for _ in range(n)] for _ in range(3)]
        assert score([HALF] * n, xs[0], y) == stat(y, xs[:1])[1] * SCALE
        assert stat(y, xs[:1])[1] + stat(y, xs[1:2])[1] == 2 * stat(y, xs[:2])[1]             # two_scores
        for g in (2, 3):
            k, e = stat(y, xs[:g])
            odds = tuple(rng.choice((1, 3, 50)) if s == g else 2 ** 63 for s in (2, 3))
            got = together(Parameters(b"d", 1, (HALF,) * n, SCALE, bytes(32), odds=odds), dict(enumerate(xs[:g])), y)
            tests = [stat(unexplained(y, xs[:i] + xs[i + 1:g]), [xs[i]]) for i in range(g)]            # `explains` of proofs/Found.v for everybody
            fair = [not by_chance(k_, (k_ - e_) // 2, odds[g - 2]) for k_, e_ in tests]
            assert (got is not None) == (all(fair) and not by_chance(k, (k - e) // 2, odds[g - 2]))    # a rule from before `each` asks for both
            new = together(Parameters(b"d", 1, (HALF,) * n, SCALE, bytes(32), odds=odds, each=True), dict(enumerate(xs[:g])), y)
            assert new == ((tuple(range(g)), k, (k - e) // 2, tuple(k_ for k_, _ in tests)) if all(fair) else None)
            assert all((k_ - e_) // 2 == (k - e) // 2 for k_, e_ in tests)                              # the slips are the same places for everybody


def test_whoever_was_not_used_is_named_no_more_often_than_the_rule_says():
    n, words = 5, list(product((0, 1), repeat=5))
    rng = random.Random(2)
    for odds in (3, 5, 16):
        for others in (1, 2):
            for _ in range(60):                                                                 # whatever the accuser knows about the others and puts into the file
                known, y = [rng.choice(words) for _ in range(others)], [rng.choice((0, 1, None)) for _ in range(n)]
                hits = sum(not by_chance(k, (k - e) // 2, odds) for k, e in (stat(unexplained(y, known), [x]) for x in words))
                assert odds * hits <= len(words)


def test_people_who_mix_whole_copies_are_always_found_from_the_places_that_the_program_names():
    rng = random.Random(9)
    for people, places in ((2, personal.PAIR), (3, personal.THREE)):
        rule = personal.rule(b"d", places)
        slips = proof.slips_alone(places, rule.threshold // SCALE)
        for turn_ in range(25):
            drawn = {i: [rng.randrange(2) for _ in range(places)] for i in range(people)}
            as_ints = [sum(b << i for i, b in enumerate(d)) for d in drawn.values()]
            file = beside.clever(as_ints, places, rule) if turn_ % 2 else None                    # every second time in the cleverest way we know
            found = [file >> i & 1 if turn_ % 2 else rng.choice([d[i] for d in drawn.values()]) for i in range(places)]
            alone = [i for i, d in drawn.items() if sum(a != b for a, b in zip(d, found)) <= slips]
            assert alone or together(rule, drawn, found)


def test_every_case_of_a_short_text_keeps_to_the_bounds():
    n = 7                                                                                     # every draw and every file there is
    words = list(product((0, 1), repeat=n))
    files = [y for y in product((0, 1, None), repeat=n) if y[:3] == tuple(sorted(y[:3], key=str))]
    for limit in (2, 3, 4):
        assert max(sum(stat(y, [x])[1] > limit for x in words) for y in files) / 2 ** n == _exact(n, limit)
    n = 4
    words = list(product((0, 1), repeat=n))
    for g, odds in ((2, 5), (3, 5), (2, 16)):
        for y in product((0, 1, None), repeat=n):
            passed = sum(not by_chance(k, (k - e) // 2, odds) for k, e in (stat(y, t) for t in product(words, repeat=g)))
            assert odds * passed <= 2 ** (g * n)
        for y in product((0, 1), repeat=n):                                                   # made from the group's own copies, with enough alike: always reported
            for t in product(words, repeat=g):
                if all(y[i] in {x[i] for x in t} for i in range(n)) and odds <= 2 ** stat(y, t)[0]:
                    assert not by_chance(*(lambda k, e: (k, (k - e) // 2))(*stat(y, t)), odds)


def test_the_whole_bound_and_what_a_group_rule_may_be():
    odds = odds_for(100, 10, 5e-4)              # what documents from before 24 Dec 2026 hold
    assert odds == (4 * comb(100, 2) * 10 * 4000, 8 * comb(100, 3) * 10 * 4000)
    assert all(new >= old for new, old in zip(personal.EARLY[1][1:], odds))
    for n in (32, 100, 2000):
        p = parameters(b"d", 1, [HALF] * n, accusation.threshold_for([HALF] * n, 5e-4, 2000), odds=odds)
        assert group_bound(p, 100, 10) == 5e-4 and false_accusation_bound(p, 2000) <= 5e-4 and personal._bound(p) <= personal.RATE
        assert p.threshold == proof.least_limit(n, 4_000_000) * SCALE
    plain = parameters(b"d", 1, [HALF] * 32, SCALE)
    assert Parameters(b"d", 1, plain.bias, SCALE, plain.salt, odds=odds).commitment() != plain.commitment()          # fixed in the log with the rest
    for bad in ({"odds": (0,)}, {"odds": (2 ** 64,)}, {"odds": odds, "segments": 2}, {"odds": odds, "bias": (HALF, HALF + 1)}):
        with pytest.raises(AccusationError, match="groups"):
            Parameters(**({"document_id": b"d", "coalition": 1, "bias": (HALF, HALF), "threshold": SCALE, "salt": bytes(32)} | bad))


@pytest.mark.skipif(not shutil.which("coqc"), reason="needs the Coq proof checker")
def test_the_proof_checker_accepts_the_general_part(tmp_path):
    import subprocess
    shutil.copy(ROOT / "proofs" / "PersonalCopies.v", tmp_path)
    r = subprocess.run(["coqc", "-q", "PersonalCopies.v"], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
