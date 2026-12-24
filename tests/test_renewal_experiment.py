import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("renewal_experiment", ROOT / "scripts" / "renewal_experiment.py")
ex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ex)


def test_deadline_only_schedule_renews_everything_the_year_before_an_end_date():
    acts = {y: k for y in ex.YEARS if (k := ex.deadline_kind(y))}
    # SHA-1 ends 2029, RSA and Ed25519 end 2031, SHA-256 ends 2040
    assert acts == {2028: "rehash", 2030: "timestamp", 2039: "rehash"}


@pytest.fixture(scope="module")
def results():
    signer = ex.SLHDSASigner("slh-dsa-sha2-256s", seeds=(b"a" * 32, b"b" * 32, b"c" * 32))
    return {s: ex.run(s, 25, 0, signer) for s in ("none", "deadline-all", "inventory-driven")}


def test_deadline_only_schedule_is_sound_and_costs_no_less_than_the_planner(results):
    fair, planner = results["deadline-all"], results["inventory-driven"]
    assert results["none"]["uncovered_record_years"] > 0       # the archive does need renewal
    assert fair["uncovered_record_years"] == planner["uncovered_record_years"] == 0
    assert fair["signatures"] == 3
    assert planner["links"] <= fair["links"] and planner["content_reads"] <= fair["content_reads"]
