import dataclasses
import math
import random

import pytest

from leaktrace.accusation import (
    P_ONE, SCALE, AccusationError, Parameters, Segment, commit, draw_bias, false_accusation_bound, judge,
    mark_commitment, parameters, score, threshold_for,
)
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, issue, key_id

SIGNER = MLDSASigner(seed=b"d" * 32)
PEOPLE = {n: MLDSASigner(seed=n.encode().ljust(32)) for n in ("alice", "bob")}
ENROLLED = {key_id(s.alg, s.public_key()): (s.alg, s.public_key()) for s in PEOPLE.values()}
DELIVERY = Recipient(seed=b"k" * 64)
M, RATE, TRIALS = 600, 1e-6, 4


def world(segments=1, faulty=0, length=M, threshold=None):
    rng = random.Random(7)
    bias = [rng.randrange(P_ONE // 10, P_ONE * 9 // 10) for _ in range(length)]
    z = threshold or threshold_for(bias, RATE, TRIALS, segments)
    params = parameters(b"doc", 2, bias, z, segments, faulty)
    log = MerkleLog()
    at = commit(log, params)
    words, receipts = {}, {}
    for i, (n, signer) in enumerate(PEOPLE.items()):
        bits = [int(rng.randrange(P_ONE) < p) for p in bias]
        words[n] = [Segment(tuple(params.part(bits, j)), bytes([i, j]) * 16) for j in range(segments)]
        mark = mark_commitment([w.commitment(params, j) for j, w in enumerate(words[n])])
        ack = acknowledge(signer, b"doc", n.encode(), 1, key_id(SIGNER.alg, SIGNER.public_key()),
                          DELIVERY.alg, DELIVERY.public_key(), mark)
        receipts[n] = issue(log, SIGNER, b"doc", n.encode(), 1, ack, signer.public_key())
    return log, params, at, receipts, words


@pytest.fixture(scope="module")
def case():
    return world()


def bits(segments):
    return [b for s in segments for b in s.bits]


def run(case, who="alice", found=None, params=None, at=None, segments=None, receipt=None, keys=ENROLLED,
        trials=TRIALS, false_rate=RATE):
    log, p, i, receipts, words = case
    i = i if at is None else at
    return judge(params or p, i, log.inclusion_proof(i), receipt or receipts[who], log.size, log.root(),
                 segments or words[who], bits(words["alice"]) if found is None else found, keys,
                 trials=trials, false_rate=false_rate)


def test_leaker_scores_above_the_committed_threshold_and_others_do_not(case):
    assert run(case)[0] == "guilty"
    verdict, s = run(case, who="bob")
    assert verdict == "inconclusive" and s < run(case)[1]


def test_unreadable_copy_is_inconclusive(case):
    assert run(case, found=[None] * M) == ("inconclusive", (0,))


def test_codeword_other_than_the_acknowledged_one_is_refused(case):
    """The distributor cannot pin the leaked copy's codeword, or an edited one, on Bob."""
    log, p, _, _, words = case
    bob = words["bob"][0]
    edited = Segment((1 - bob.bits[0],) + bob.bits[1:], bob.salt)
    for wrong in (words["alice"][0], edited, Segment(bob.bits, bytes(32)), b"\x00" * 48):
        with pytest.raises(AccusationError, match="not the one the recipient acknowledged"):
            run(case, who="bob", segments=[wrong])


def test_accusation_needs_the_recipients_own_signature(case):
    log, p, _, receipts, words = case
    bare = dataclasses.replace(receipts["bob"], ack=None)
    stolen = dataclasses.replace(receipts["bob"], ack=receipts["alice"].ack)      # names Bob's session
    for receipt, keys in [(bare, ENROLLED), (stolen, ENROLLED), (receipts["bob"], {})]:
        with pytest.raises(AccusationError, match="acknowledged this release"):
            run(case, receipt=receipt, keys=keys, segments=words["alice"])


def test_parameters_that_miss_the_agreed_rate_are_refused():
    """A low threshold, or a bias vector the distributor made predictable, is caught by the bound."""
    with pytest.raises(AccusationError, match="below the agreed rate"):
        run(world(threshold=20 * SCALE), who="bob")
    with pytest.raises(AccusationError, match="below the agreed rate"):
        run(world(), trials=10**9)


@pytest.fixture(scope="module")
def split():
    return world(segments=4, faulty=1, length=2400)


def test_one_bad_dealer_cannot_name_anybody_or_hide_the_leaker(split):
    _, p, _, _, words = split
    guess = random.Random(3)
    framed = list(words["bob"][0].bits) + [guess.randrange(2) for _ in range(1800)]   # dealer 0 told the distributor
    verdict, scores = run(split, who="bob", found=framed)
    assert verdict == "inconclusive" and scores[0] > p.threshold
    wiped = [None] * 600 + bits(words["alice"])[600:]                                 # dealer 0 helped the leaker
    assert run(split, found=wiped)[0] == "guilty"


def test_an_unopened_segment_counts_for_nobody(split):
    _, p, _, _, words = split
    a = words["alice"]
    closed = [s.commitment(p, j) for j, s in enumerate(a)]
    assert run(split, segments=[a[0], a[1], *closed[2:]])[0] == "guilty"
    verdict, scores = run(split, segments=[a[0], *closed[1:]])
    assert verdict == "inconclusive" and scores[1:] == (0, 0, 0)


def test_two_leakers_can_split_the_segments_between_them(split):
    """Why (coalition + 1) * faulty + 1: two leakers and one bad dealer. Each honest segment names
    one of them, and with three honest segments one of them is named twice."""
    _, p, _, _, words = split
    a, b = bits(words["alice"]), bits(words["bob"])
    found = [None] * 600 + a[600:1200] + b[1200:1800] + a[1800:]
    assert run(split, found=found)[0] == "guilty" and run(split, who="bob", found=found)[0] == "inconclusive"
    with pytest.raises(AccusationError, match="faulty"):
        dataclasses.replace(p, segments=3)          # would leave two honest segments, one for each


def test_threshold_meets_the_requested_rate_and_not_by_a_wide_margin():
    bias = draw_bias(500, 3, random.Random(1))
    for rate, trials, segments in [(1e-3, 1, 1), (1e-6, 2000, 1), (1e-6, 2000, 2)]:
        z = threshold_for(bias, rate, trials, segments)
        got = false_accusation_bound(parameters(b"d", 3, bias, z, segments), trials)
        assert rate / 4 < got <= rate
        assert false_accusation_bound(parameters(b"d", 3, bias, z * 9 // 10, segments), trials) > rate


def test_innocents_stay_under_the_bound_for_a_hostile_copy():
    """Found symbols picked per position to help the accuser most: the measured rate stays below."""
    rng = random.Random(5)
    bias = draw_bias(150, 2, rng)
    z = threshold_for(bias, 0.05)
    hostile = [int(p < P_ONE // 2) for p in bias]          # the rare symbol: largest gain on a match
    hits = sum(score(bias, [int(rng.randrange(P_ONE) < p) for p in bias], hostile) > z for _ in range(3000))
    assert hits / 3000 <= 0.05


def test_bias_stays_inside_the_cutoff():
    t = P_ONE / (300 * 4)
    assert all(t - 1 <= p <= P_ONE - t + 1 for p in draw_bias(2000, 4))


@pytest.mark.parametrize("kw", [dict(false_rate=0), dict(false_rate=1), dict(trials=0), dict(segments=0), dict(segments=3)])
def test_bad_threshold_requests_are_refused(kw):
    with pytest.raises(AccusationError):
        threshold_for([P_ONE // 2] * 4, **({"false_rate": 0.1} | kw))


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


@pytest.mark.parametrize("bad", ["bias0", "bias1", "empty", "threshold", "coalition", "salt", "length", "symbol",
                                 "even", "uneven", "negative"])
def test_bad_accusation_input_is_refused(bad):
    ok = dict(document_id=b"d", coalition=1, bias=(5,), threshold=1, salt=bytes(32))
    change = {"bias0": {"bias": (0,)}, "bias1": {"bias": (P_ONE,)}, "empty": {"bias": ()}, "threshold": {"threshold": 0},
              "coalition": {"coalition": 0}, "salt": {"salt": b""},
              "even": {"bias": (5, 5), "segments": 2, "faulty": 1}, "uneven": {"bias": (5, 5), "segments": 3, "faulty": 1},
              "negative": {"faulty": -1}}
    with pytest.raises(AccusationError):
        if bad == "length":
            score([5], [1, 0], [1])
        elif bad == "symbol":
            score([5], [2], [1])
        else:
            Parameters(**(ok | change[bad]))


def test_one_of_two_people_is_over_the_threshold_however_they_choose():
    from leaktrace.accusation import P_ONE, SCALE, one_of_two, score, threshold_for
    n, rng = 160, random.Random(4)
    bias = [P_ONE // 2] * n
    limit = threshold_for(bias, 5e-4, 2000)
    assert limit == 63 * SCALE and .995 < one_of_two(n, limit) < 1 and one_of_two(64, threshold_for(bias[:64], 5e-4, 2000)) < .05
    assert one_of_two(3, 1 * SCALE) == .5 and one_of_two(3, 3 * SCALE) == 0        # counted by hand: 2 or 3 of 3 alike, and never more than 3
    for choose in (lambda a, b, i: rng.choice((a, b)), lambda a, b, i: a if i % 7 else b, lambda a, b, i: min(a, b), lambda a, b, i: (a, b)[i > n // 2]):
        a, b = ([rng.randrange(2) for _ in range(n)] for _ in range(2))
        found = [choose(x, y, i) for i, (x, y) in enumerate(zip(a, b))]
        alike = sum(x == y for x, y in zip(a, b))
        assert score(bias, a, found) + score(bias, b, found) == 2 * alike * SCALE       # the step of the proof
