import dataclasses
import math
import random

import pytest

from leaktrace.accusation import (
    P_ONE, SCALE, AccusationError, Parameters, commit, judge, parameters, score,
)
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner
from leaktrace.receipts import issue

SIGNER = MLDSASigner(seed=b"d" * 32)
M = 400   # test sizes only: they say nothing about real false-accusation rates


@pytest.fixture
def case():
    rng = random.Random(7)
    bias = [rng.randrange(P_ONE // 10, P_ONE * 9 // 10) for _ in range(M)]
    words = {n: [int(rng.randrange(P_ONE) < p) for p in bias] for n in ("alice", "bob")}
    params = parameters(b"doc", 2, bias, 200 * SCALE)
    log = MerkleLog()
    at = commit(log, params)
    receipts = {n: issue(log, SIGNER, b"doc", n.encode(), 1) for n in words}
    return log, params, at, receipts, words


def run(case, who="alice", found=None, params=None, at=None):
    log, p, i, receipts, words = case
    i = i if at is None else at
    return judge(params or p, i, log.inclusion_proof(i), receipts[who], log.size, log.root(),
                 words[who], words["alice"] if found is None else found)


def test_leaker_scores_above_the_committed_threshold_and_others_do_not(case):
    assert run(case)[0] == "guilty"
    verdict, s = run(case, who="bob")
    assert verdict == "inconclusive" and s < run(case)[1]


def test_unreadable_copy_is_inconclusive(case):
    assert run(case, found=[None] * M) == ("inconclusive", 0)


@pytest.mark.parametrize("change", ["threshold", "bias", "coalition", "salt"])
def test_parameters_tuned_after_the_leak_are_refused(case, change):
    p = case[1]
    new = {"threshold": 1, "bias": (p.bias[0] ^ 1,) + p.bias[1:], "coalition": 3, "salt": bytes(32)}[change]
    with pytest.raises(AccusationError, match="do not match the commitment"):
        run(case, who="bob", params=dataclasses.replace(p, **{change: new}))


def test_parameters_committed_after_the_release_are_refused(case):
    log, p, *_ = case
    late = dataclasses.replace(p, threshold=1)
    with pytest.raises(AccusationError, match="before the release"):
        run(case, who="bob", params=late, at=commit(log, late))


def test_parameters_for_another_document_are_refused(case):
    log, p, *_ = case
    with pytest.raises(AccusationError, match="another document"):
        run(case, params=dataclasses.replace(p, document_id=b"other"))


def test_log_entry_hides_the_parameters(case):
    p = case[1]
    same = Parameters(p.document_id, p.coalition, p.bias, p.threshold, bytes(32))
    assert same.entry() != p.entry() and len(p.entry()) < 200
    assert p.bias[0].to_bytes(4, "big") not in p.entry()


def test_score_matches_the_symmetric_tardos_formula():
    p = 0.2
    g1, g0 = math.sqrt((1 - p) / p), math.sqrt(p / (1 - p))
    bias = [round(p * P_ONE)]
    for x, y, want in [(1, 1, g1), (0, 1, -g0), (0, 0, g0), (1, 0, -g1), (1, None, 0)]:
        assert score(bias, [x], [y]) / SCALE == pytest.approx(want, abs=1e-6)


@pytest.mark.parametrize("bad", ["bias0", "bias1", "empty", "threshold", "coalition", "salt", "length", "symbol"])
def test_bad_accusation_input_is_refused(bad):
    ok = dict(document_id=b"d", coalition=1, bias=(5,), threshold=1, salt=bytes(32))
    change = {"bias0": {"bias": (0,)}, "bias1": {"bias": (P_ONE,)}, "empty": {"bias": ()}, "threshold": {"threshold": 0},
              "coalition": {"coalition": 0}, "salt": {"salt": b""}}
    with pytest.raises(AccusationError):
        if bad == "length":
            score([5], [1, 0], [1])
        elif bad == "symbol":
            score([5], [2], [1])
        else:
            Parameters(**(ok | change[bad]))
