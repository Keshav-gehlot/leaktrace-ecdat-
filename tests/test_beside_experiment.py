import importlib.util
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("beside_experiment", ROOT / "scripts" / "beside_experiment.py")
ex = importlib.util.module_from_spec(spec)
sys.modules["beside_experiment"] = ex
spec.loader.exec_module(ex)
ODDS = ex.personal.EARLY[1][1]


def test_a_helper_gets_an_innocent_person_named_beside_them_far_more_often_than_the_proven_limit_for_wrong_reports():
    after = ex.calculated(83)
    assert after[1] > 0.005 and after[10] > 0.05          # wrong_report promises 0.001, but only if no named copy was used
    assert after[1] < after[10] < after[100] < after[1000] < 1


def test_the_documented_command_simulates_as_many_documents_as_the_paper_says():
    rows = (ROOT / "docs" / "paper" / "generated" / "beside_helper.csv").read_text(encoding="utf-8").splitlines()
    at = rows[0].split(",").index("documents")
    assert {int(r.split(",")[at]) for r in rows[1:]} == {ex.DOCUMENTS} and f"--write          {ex.DOCUMENTS:,} documents" in ex.__doc__


def test_the_stricter_rule_asks_everybody_in_a_report_to_explain_what_the_others_cannot():
    places, rng = 200, random.Random(1)
    a, b, c = (rng.getrandbits(places) for _ in range(3))
    half = (1 << places // 2) - 1
    mixed = a & half | b & ~half
    assert ex.explains(a, [b], mixed, places, ODDS) and ex.explains(b, [a], mixed, places, ODDS)
    assert not ex.explains(c, [a], mixed, places, ODDS)
    assert not ex.explains(c, [a], a, places, ODDS)       # nothing is left to explain, so nobody is named beside them


def test_two_people_who_mix_whole_copies_are_always_found_from_111_places():
    limit = lambda n: ex.personal.rule(b"d", n).threshold // (1 << 32)
    # not named alone: at least (n - limit) / 2 places where the other one explains the file; 30 of them are enough
    left = {n: (n - limit(n) + 1) // 2 for n in range(110, ex.personal.MOST + 1)}
    assert left[110] < 30 and min(left[n] for n in left if n >= 111) >= 30
    assert not ex.by_chance(30, 0, ODDS)


def test_hiding_the_number_of_tries_undoes_the_correction():
    rows = {r[0]: [float(x) for x in r[1:]] for r in ex.baselines()}
    alike, planned, first, counted = rows[100000]
    assert counted < 0.1 < planned and first > 50 and alike > 99       # per cent of documents; the limit is 0.1


@pytest.mark.parametrize("mix", list(ex.MIXES))
def test_two_leakers_are_found_in_simulation(mix):
    assert all(ex.still_found((2, 160, mix, 0, s)) for s in range(30))


def test_the_cleverest_way_to_mix_works_below_the_named_places_and_never_from_there_on():
    two, three = ex.personal.PAIR, ex.personal.THREE
    assert all(ex.still_found((2, two, ex.CLEVER, 0, s)) for s in range(100)) and all(ex.still_found((3, three, ex.CLEVER, 0, s)) for s in range(100))
    assert sum(ex.still_found((2, 83, ex.CLEVER, 0, s)) for s in range(100)) < 40 and sum(ex.still_found((3, 300, ex.CLEVER, 0, s)) for s in range(100)) < 10
