"""Pre-committed accusation: the scoring rule is fixed in the log before any copy is released.

A fingerprint-code accusation depends on a bias vector p and a threshold Z. An accuser who may
choose them after seeing the leaked copy can tune them until somebody is "guilty". So the
distributor commits to (document, coalition bound, p, Z) in the log first, and a judge
recomputes the score from the opened parameters. Committing this material in a public
write-once store before release is due to Charpentier et al. 2011 (docs/references.bib);
the code is Tardos 2008 and the score below is its symmetric variant.

The commitment is SHA-384 over the parameters and a 32-byte random salt, so the log does not
show p to a coalition before release. Opening it exposes p: use fresh parameters per epoch.

Scores are integers (fixed point, SCALE), so every judge gets the same number on every machine.

Whose codeword it is: the codeword is split into segments, each drawn from the committed bias by
one dealer (embedding.py) who also commits to it. The recipient signs over all segment
commitments in the receipt's acknowledgement, so a segment opened later, by its dealer or by the
recipient, is either the one that was accepted or refused. A verdict needs more than ``faulty``
segments over the threshold for the same recipient, so that many dealers working with the
distributor cannot name anybody by themselves. Tracing needs ``(coalition + 1) * faulty + 1``
segments: each honest one points at some leaker, but not always at the same one, and only that
many leave one of the c0 leakers with more than ``faulty``.

How often the wrong person is named: ``false_accusation_bound`` is a Chernoff bound on an
innocent codeword's score, computed from the committed bias and threshold and taken at the worst
found symbol in every position. It therefore holds for any coalition size, any mixing strategy
and any reading noise, and for a bias vector chosen by a dishonest distributor. It needs one
thing: the found symbols were chosen without knowledge of that codeword. ``judge`` recomputes it
and refuses parameters that miss the agreed rate. Two consequences:
* the coalition bound c0 affects only whether a leaker is caught, never whether an innocent is;
* an opened segment is known, so its receipt must never be judged against a later copy. Dealers
  should score privately and open only what passed.
For a bias of 1/2 everywhere the bound is not an estimate but the exact count.

Several people together (``together``): two or three who mix their copies can keep every single score low. So a dealer who holds
the whole codeword also asks of every two and every three recipients whether each of them explains symbols that the others cannot
(``each``): where all the others received something else than the copy says, this one has to fit more often than chance explains.
Without that, an accuser with one helper gets innocent people named beside the helper (scripts/beside_experiment.py). The idea is
Meerwald and Furon's (docs/references.bib). proofs/ holds machine-checked proofs of the counting, docs/PERSONAL_COPIES_PROOF.md
says what they cover. Rules without ``each`` are from before 26 Dec 2026 and stay checkable.

Many files (``later``): whoever compares enough files finds one that fits an innocent person by chance. A rule with ``later``
gets stricter with the number of the comparison (``stage``), so that all comparisons together, without an end, stay within the
rate. looks.py is about who counts them.

Not here: the choice of code length (scripts/accusation_experiment.py measures what lengths
achieve), and reading the symbols out of a leaked copy (that is the watermark's decoder).
"""

from __future__ import annotations

import hashlib
import math
import secrets
import struct
from bisect import bisect_left
from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache, reduce
from itertools import combinations
from math import isqrt
from operator import and_, or_
from typing import Mapping, Sequence

from .merkle import DEFAULT_HASHER, verify_inclusion
from .receipts import Receipt, _field, verify_acknowledged

TAG = b"leaktrace/accusation/v2"
P_ONE = 1 << 32          # bias p_i is stored as an integer p_i / 2^32, strictly between 0 and 1
SCALE = 1 << 32          # score unit: a score of 1.0 is SCALE
SALT_LEN = 32
MAX_LEN = 1 << 20
GUILTY, INCONCLUSIVE = "guilty", "inconclusive"
FIRST = 10               # comparisons under the threshold and the odds themselves; after them ``later`` holds


def stage(look: int) -> int | None:
    """None for the first ten comparisons, then 0 for the next 100, 1 for the next 1,000, 2 for the next 10,000 and so on. Each stage is
    16 times as strict as the one before for ten times as many files, so all of them add up (proofs/PersonalCopies.v, game_blocks)."""
    if look < 1:
        raise AccusationError("comparisons are counted from 1")
    left, i = look - 1 - FIRST, 0
    while left >= 100 * 10 ** i:
        left, i = left - 100 * 10 ** i, i + 1
    return None if left < 0 else i


class AccusationError(ValueError):
    pass


@dataclass(frozen=True)
class Parameters:
    document_id: bytes
    coalition: int           # coalition bound c0 the parameters were chosen for
    bias: tuple[int, ...]    # p_i * P_ONE
    threshold: int           # Z * SCALE, for each segment
    salt: bytes
    segments: int = 1        # equal parts of the codeword, one dealer each
    faulty: int = 0          # dealers that may work with the distributor or with a leaker
    odds: tuple[int, ...] = ()      # for groups of 2, 3, ... recipients: one group in so many may pass by chance, for each file
    later: tuple[int, ...] = ()     # after the first ten files: one recipient, two, three ... in so many, 16 times as many with each stage
    each: bool = False       # everybody in a group has to explain what the others cannot

    def __post_init__(self) -> None:
        if not 1 <= len(self.bias) <= MAX_LEN or any(not 0 < p < P_ONE for p in self.bias):
            raise AccusationError("bias must be 1..2^20 integers strictly between 0 and 2^32")
        if self.coalition < 1 or not 0 < self.threshold < 2**63:
            raise AccusationError("coalition bound and threshold must be positive")
        if len(self.salt) != SALT_LEN:
            raise AccusationError("salt must be 32 bytes")
        if self.faulty < 0 or self.segments < (self.coalition + 1) * self.faulty + 1 or len(self.bias) % self.segments:
            raise AccusationError("need at least (coalition + 1) * faulty + 1 segments of equal length")
        if self.odds and (self.segments != 1 or any(p != P_ONE // 2 for p in self.bias) or any(not 0 < o < 2**64 for o in self.odds)):
            raise AccusationError("groups can be compared only by one dealer and with a bias of 1/2")
        if self.later and (len(self.later) != len(self.odds) + 1 or any(p != P_ONE // 2 for p in self.bias) or any(not 0 < o < 2**64 for o in self.later)):
            raise AccusationError("a rule for later files needs a bias of 1/2 and one number for each size of group")
        if self.each and not self.odds:
            raise AccusationError("a rule for everybody in a group needs groups")

    def at(self, look: int) -> tuple[int, ...]:
        """What holds instead of the threshold and the odds at this comparison: one recipient, two, three in so many. Empty for the first ten."""
        i = stage(look)
        if i is None:
            return ()
        if not self.later:
            raise AccusationError(f"this document's rule covers {FIRST} files, not {look}")
        return tuple(o * 16 ** i for o in self.later)

    def part(self, sequence: Sequence, index: int) -> Sequence:
        """Segment ``index`` of anything as long as the codeword."""
        if not 0 <= index < self.segments or len(sequence) != len(self.bias):
            raise AccusationError("no such segment, or a sequence of another length than the codeword")
        n = len(self.bias) // self.segments
        return sequence[index * n:(index + 1) * n]

    def commitment(self) -> bytes:
        body = (TAG + b"/params" + _field(self.document_id) + _field(self.salt)
                + struct.pack(">QQQQQ", self.coalition, self.threshold, self.segments, self.faulty, len(self.bias))
                + b"".join(struct.pack(">I", p) for p in self.bias)
                + (b"/together" + b"".join(struct.pack(">Q", o) for o in self.odds) if self.odds else b"")
                + (b"/later" + b"".join(struct.pack(">Q", o) for o in self.later) if self.later else b"") + (b"/each" if self.each else b""))
        return hashlib.sha384(body).digest()

    def entry(self) -> bytes:
        """What goes into the log: the document and the commitment, not the parameters."""
        return TAG + b"/commit" + _field(self.document_id) + _field(self.commitment())


def parameters(document_id: bytes, coalition: int, bias: Sequence[int], threshold: int,
               segments: int = 1, faulty: int = 0, odds: Sequence[int] = (), later: Sequence[int] = (), each: bool = False) -> Parameters:
    return Parameters(document_id, coalition, tuple(bias), threshold, secrets.token_bytes(SALT_LEN), segments, faulty, tuple(odds), tuple(later), each)


def params_json(p: Parameters) -> dict:
    """Only for a bias of 1/2, which is what personal copies use."""
    return {"document_id": p.document_id.decode(), "coalition": p.coalition, "places": len(p.bias), "threshold": p.threshold, "salt": p.salt.hex(),
            "segments": p.segments, "faulty": p.faulty} | ({"odds": list(p.odds)} if p.odds else {}) | ({"later": list(p.later)} if p.later else {}) | ({"each": True} if p.each else {})


def params_from(d: Mapping) -> Parameters:
    if not 0 < d["places"] <= MAX_LEN:
        raise AccusationError("a rule needs places")
    return Parameters(d["document_id"].encode(), d["coalition"], (P_ONE // 2,) * d["places"], d["threshold"], bytes.fromhex(d["salt"]), d["segments"], d["faulty"],
                      tuple(d.get("odds", ())), tuple(d.get("later", ())), d.get("each", False) is True)


@dataclass(frozen=True)
class Segment:
    """One dealer's part of one recipient's codeword, with the salt that hides it until opened."""
    bits: tuple[int, ...]
    salt: bytes

    def commitment(self, params: Parameters, index: int) -> bytes:
        if len(self.salt) != SALT_LEN or any(b not in (0, 1) for b in self.bits):
            raise AccusationError("a segment is 0/1 symbols and a 32-byte salt")
        if len(self.bits) != len(params.bias) // params.segments:
            raise AccusationError("segment has the wrong length")
        return hashlib.sha384(TAG + b"/segment" + _field(params.commitment()) + struct.pack(">Q", index)
                              + _field(self.salt) + bytes(self.bits)).digest()


def mark_commitment(segment_commitments: Sequence[bytes]) -> bytes:
    """What the recipient signs (``receipts.acknowledge``): all segment commitments, in order."""
    return hashlib.sha384(TAG + b"/mark" + b"".join(_field(c) for c in segment_commitments)).digest()


def draw_bias(length: int, coalition: int, rng=None) -> list[int]:
    """Bias vector from Tardos's arcsine density with his cutoff t = 1 / (300 c0)."""
    rng = rng or secrets.SystemRandom()
    edge = math.asin(math.sqrt(1 / (300 * coalition)))
    return [min(max(round(math.sin(rng.uniform(edge, math.pi / 2 - edge)) ** 2 * P_ONE), 1), P_ONE - 1)
            for _ in range(length)]


def _weights(q: int) -> tuple[int, int]:
    """(gain on a match, loss on a mismatch) where q / P_ONE is the probability of the found symbol."""
    return isqrt((P_ONE - q) * SCALE * SCALE // q), isqrt(q * SCALE * SCALE // (P_ONE - q))


def _log_mgf(bias: Sequence[int]):
    """K(t): the sum over positions of log E[exp(t * score)] for an innocent, at the worst found symbol."""
    sides = []
    for p in bias:
        for q in (p, P_ONE - p):
            gain, loss = _weights(q)
            sides.append((gain / SCALE, loss / SCALE, math.log(q / P_ONE), math.log1p(-q / P_ONE)))

    def one(t, gain, loss, log_q, log_rest):
        a, b = log_q + t * gain, log_rest - t * loss
        return max(a, b) + math.log1p(math.exp(-abs(a - b)))

    def k(t: float) -> float:
        # 0.0: an unreadable position. The factor covers floating-point error, which is far smaller.
        return (1 + 1e-9) * sum(max(0.0, one(t, *sides[i]), one(t, *sides[i + 1])) for i in range(0, len(sides), 2))
    return k


def _minimise(f) -> float:
    """Smallest value found of a function with one valley, over t in [1e-6, 1e2] on a log scale.
    Every t gives a valid bound, so stopping short of the minimum is safe, only less tight."""
    lo, hi, r = math.log(1e-6), math.log(1e2), (math.sqrt(5) - 1) / 2
    x, y = hi - r * (hi - lo), lo + r * (hi - lo)
    fx, fy = f(math.exp(x)), f(math.exp(y))
    for _ in range(40):
        if fx < fy:
            hi, y, fy = y, x, fx
            x = hi - r * (hi - lo)
            fx = f(math.exp(x))
        else:
            lo, x, fx = x, y, fy
            y = lo + r * (hi - lo)
            fy = f(math.exp(y))
    return min(fx, fy)


def _fair(bias: Sequence[int]) -> bool:
    return all(p == P_ONE // 2 for p in bias)


@lru_cache(maxsize=4096)
def _exact(places: int, limit: int) -> Fraction:
    """The chance that `places` fair coins, +1 or -1 each, add up to more than ``limit``. With fewer places it is never larger,
    except that an even and an odd number differ, so both are counted (proofs/PersonalCopies.v, limit_rare)."""
    def tail(n: int) -> Fraction:
        total, c, heads = 0, 1, n
        while 2 * heads - n > limit and heads >= 0:
            total, c, heads = total + c, c * heads // (n - heads + 1), heads - 1
        return Fraction(total, 2 ** n)
    return max(tail(places), tail(places - 1))


def false_accusation_bound(params: Parameters, trials: int = 1) -> float:
    """Upper bound on the chance that a verdict ever names somebody whose codeword was not used.

    ``trials`` is how many (codeword, found symbols) pairs an adversary gets to try: with R logged
    receipts for the document and L copies judged, 2 * R * L. The 2 is for the one thing a
    distributor may see before choosing the copy, whether the recipient reported success or
    failure on opening (docs/paper/EMBEDDING_PROTOCOL.md)."""
    if trials < 1:
        raise AccusationError("trials must be at least 1")
    if _fair(params.bias):
        return float(min(1, trials * params.segments * _exact(len(params.bias) // params.segments, params.threshold // SCALE)))
    z, total = params.threshold / SCALE, 0.0
    for j in range(params.segments):
        k = _log_mgf(params.part(params.bias, j))
        total += math.exp(max(_minimise(lambda t: k(t) - t * z), -700.0))
    return min(1.0, trials * total)


def one_of_two(places: int, threshold: int) -> float:
    """Least chance that somebody is over the threshold when two people make a copy out of their two, for a bias of 1/2.

    Proof. At every place the copy holds what one of the two received. With a bias of 1/2 a match scores 1 and a mismatch
    -1, so where the two received the same both score 1, and where they differ one scores 1 and the other -1. Their scores
    add up to twice the number of places where they received the same, so one of them has at least that number, whatever
    they chose. That number is binomial(places, 1/2), and it was drawn before they saw anything. Places that are missing
    from the copy count for nobody: each can lower it by one. Nothing is claimed for three people, or for swapped and
    rewritten places, where the copy holds what neither received."""
    return sum(math.comb(places, k) for k in range(threshold // SCALE + 1, places + 1)) / 2 ** places


def threshold_for(bias: Sequence[int], false_rate: float, trials: int = 1, segments: int = 1) -> int:
    """A threshold for which ``false_accusation_bound`` stays at or below ``false_rate``."""
    if not 0 < false_rate < 1 or trials < 1 or segments < 1 or not bias or len(bias) % segments:
        raise AccusationError("need a rate between 0 and 1, positive counts and equal segments")
    if _fair(bias):                 # the smallest whole number that keeps the exact count within the rate
        n, most = len(bias) // segments, Fraction(false_rate) / (trials * segments)
        return max(1, bisect_left(range(n + 1), True, key=lambda z: _exact(n, z) <= most)) * SCALE
    n, target = len(bias) // segments, math.log(trials * segments / false_rate) + 1e-6
    ks = [_log_mgf(bias[j * n:(j + 1) * n]) for j in range(segments)]
    return math.ceil(max(_minimise(lambda t, k=k: (k(t) + target) / t) for k in ks) * SCALE)


def odds_for(receipts: int, copies: int, false_rate: float, sizes: Sequence[int] = (2, 3)) -> tuple[int, ...]:
    """The odds that keep every group of innocent recipients, for all files together, below ``false_rate``. Each size gets an equal
    share. 2 ** size is for what a distributor may see before it chooses the copy: whether each of them reported success or failure."""
    return tuple(math.ceil(2 ** g * math.comb(receipts, g) * copies * len(sizes) / Fraction(str(false_rate))) for g in sizes)


def _tests(params: Parameters, receipts: int) -> list[int]:
    """How many tests an innocent could pass, for groups of 2, 3, ..., times 2 for each person tested whose program told one yes or no."""
    one = lambda g: 2 * receipts * math.comb(receipts - 1, g - 1) if params.each else 2 ** g * math.comb(receipts, g)
    return [one(g) for g in range(2, len(params.odds) + 2)]


def group_bound(params: Parameters, receipts: int, copies: int) -> float:
    """Upper bound on the chance that ever a group is reported in which nobody's codeword was used; with ``each``, in which somebody's was not."""
    return float(sum(Fraction(n * copies, o) for n, o in zip(_tests(params, receipts), params.odds)))


def whole_bound(params: Parameters, receipts: int) -> float:
    """Upper bound on the chance that ever anybody is reported whose codeword was not used, for any number of files: alone, or in a group in which
    nobody's was. With ``each`` it covers everybody in every group (proofs/Named.v).
    The stages add up to 100 * (1 + 10/16 + 100/256 + ...) = 800/3 files at the first one's odds."""
    if not params.later:
        raise AccusationError("this rule covers a fixed number of files only")
    sizes = [2 * receipts * params.segments] + _tests(params, receipts)
    return (false_accusation_bound(params, 2 * receipts * FIRST) + group_bound(params, receipts, FIRST)
            + float(sum(Fraction(800 * n, 3 * o) for n, o in zip(sizes, params.later))))


@lru_cache(maxsize=65536)
def by_chance(alike: int, slips: int, odds: int) -> bool:
    """False if a group's agreement with the found symbols is too good for chance: of the ``alike`` places where all of them received
    the same and the copy can be read, only ``slips`` say something else. Whole numbers only, so everybody gets the same answer."""
    total, c, all_ = 0, odds, 2 ** alike
    for i in range(slips + 1):              # odds * (C(alike, 0) + ... + C(alike, slips)), stopped as soon as it is too much
        total += c
        if total > all_:
            return True
        c = c * (alike - i) // (i + 1)
    return False


def passes(params: Parameters, index: int, bits: Sequence[int], found: Sequence[int | None], look: int = 1) -> bool:
    """Does one dealer's part of a codeword fit the found symbols better than chance explains, at this comparison?"""
    mine, strict = params.part(found, index), params.at(look)
    if not strict:
        return score(params.part(params.bias, index), bits, mine) > params.threshold
    if len(bits) != len(mine):
        raise AccusationError("bias, codeword and found symbols must have the same length")
    fits = [x == y for x, y in zip(bits, mine) if y is not None]
    return not by_chance(len(fits), fits.count(False), strict[0])


@lru_cache(maxsize=65536)
def most_slips(alike: int, odds: int) -> int:
    """The largest number of slips that chance does not explain; -1 if chance explains even none."""
    total, c, s = 0, odds, -1
    while s < alike and (total := total + c) <= 1 << alike:
        s, c = s + 1, c * (alike - s - 1) // (s + 2)
    return s


def explained(own: Sequence[int], slips: int, odds: int) -> bool:
    """Does everybody in a group explain what the others cannot? ``own``: for each, the readable places where all the others received something else
    than the copy says. ``slips``: the places where nobody in the group received it. They are among the places of everybody."""
    return all(0 <= slips <= k and not by_chance(k, slips, odds) for k in own)


def together(params: Parameters, codewords: Mapping, found: Sequence[int | None], look: int = 1) -> tuple[tuple, int, int, tuple] | None:
    """(names, places alike, slips, ``own`` of ``explained``) of the smallest group whose copies together explain the found one, or None.

    Run in private by the one dealer, and only when no single codeword passes. Of several groups of one size it is the one that
    fits best. A document with a rule from before ``each`` has to meet that rule and this one."""
    readable = sum(1 << i for i, b in enumerate(found) if b is not None)
    ones = sum(1 << i for i, b in enumerate(found) if b == 1)
    wrong = {name: (sum(1 << i for i, b in enumerate(bits) if b == 1) ^ ones) & readable for name, bits in codewords.items()}
    for size, odds in enumerate(params.at(look)[1:] or params.odds, 2):
        best, least = None, next(k for k in range(65) if odds <= 1 << k)     # with fewer places of their own nobody explains anything
        near = [n for n, w in wrong.items() if w.bit_count() >= least]
        # the places of one person are those where all the others are wrong; the slips are those where everybody is
        rest = {names: reduce(and_, (wrong[n] for n in names)) for names in combinations(near, size - 1)}
        own = {names: m.bit_count() for names, m in rest.items()}
        for names, others in rest.items():
            if own[names] < least:
                continue
            for last in near[near.index(names[-1]) + 1:]:
                k = min([own[names]] + [own[names[:i] + names[i + 1:] + (last,)] for i in range(size - 1)])
                slips = (others & wrong[last]).bit_count()
                if k < least or slips > most_slips(k, odds):                 # more places never allow fewer slips, so the least one decides
                    continue
                group = *names, last
                alike = slips + (readable & ~reduce(or_, (wrong[n] for n in group))).bit_count()
                if (params.each or not by_chance(alike, slips, odds)) and (best is None or (slips, slips - alike) < best[1]):
                    best = group, (slips, slips - alike), alike
        if best:
            group, (slips, _), alike = best
            return group, alike, slips, tuple(own[group[:i] + group[i + 1:]] for i in range(size))
    return None


def meets(params: Parameters, look: int, size: int, said: Mapping) -> bool:
    """Do the numbers in a dealer's signed answer about a group of this size meet the document's rule? They stay the dealer's word: the codewords are
    closed. The server asks this, and so does everybody outside."""
    strict, n = params.at(look)[1:] or params.odds, len(params.bias)
    alike, slips, own = said["alike"], said["slips"], said.get("own")
    if not 2 <= size <= len(strict) + 1 or type(alike) is not int or type(slips) is not int or not 0 <= slips <= alike <= n:
        return False
    if params.each:
        return isinstance(own, list) and len(own) == size and all(type(k) is int and k <= n for k in own) and explained(own, slips, strict[size - 2])
    return not by_chance(alike, slips, strict[size - 2])         # a rule from before 26 Dec 2026


def commit(log, params: Parameters) -> int:
    """Append the commitment; returns its log index. Do this before the first release."""
    return log.append(params.entry())


def score(bias: Sequence[int], codeword: Sequence[int], found: Sequence[int | None]) -> int:
    """Symmetric Tardos score of one codeword against the symbols read from the leaked copy.

    ``None`` marks a position that could not be read; it counts for nobody."""
    if not len(bias) == len(codeword) == len(found):
        raise AccusationError("bias, codeword and found symbols must have the same length")
    total = 0
    for p, x, y in zip(bias, codeword, found):
        if x not in (0, 1) or y not in (0, 1, None):
            raise AccusationError("symbols must be 0 or 1 (or None where unreadable)")
        if y is None:
            continue
        gain, loss = _weights(p if y == 1 else P_ONE - p)
        total += gain if x == y else -loss
    return total


def judge(params: Parameters, commit_index: int, commit_proof: Sequence[bytes], receipt: Receipt,
          tree_size: int, root: bytes, segments: Sequence[Segment | bytes], found: Sequence[int | None],
          recipient_keys: Mapping[bytes, tuple[str, bytes]], *, trials: int, false_rate: float,
          hasher=DEFAULT_HASHER, looks: Sequence[int] | None = None) -> tuple[str, tuple[int, ...]]:
    """(verdict, score of each segment), or AccusationError if the evidence does not hold together.

    ``tree_size`` and ``root`` are those of a head the caller has already checked
    (``witness.verify_witnessed``), and ``receipt`` one checked with ``receipts.verify_logged``.
    ``segments`` holds the opened segments, or only the commitment where nobody opened one: that
    segment scores 0. ``recipient_keys`` are the enrolled keys; ``trials`` and ``false_rate`` as in
    ``false_accusation_bound``. ``looks``: for a rule that covers any number of files, the number each dealer gave to this
    comparison (looks.py); ``trials`` then counts the first ten files. The answer is "guilty" or "inconclusive", never "innocent".
    """
    if params.document_id != receipt.document_id:
        raise AccusationError("parameters are for another document")
    if not commit_index < receipt.log_index:
        raise AccusationError("parameters were not committed before the release")
    if not 0 <= commit_index < tree_size or not verify_inclusion(
            hasher(b"\x00" + params.entry()), commit_index, tree_size, list(commit_proof), root, hasher):
        raise AccusationError("opened parameters do not match the commitment in the log")
    if not verify_acknowledged(receipt, recipient_keys):
        raise AccusationError("no enrolled recipient acknowledged this release")
    if len(segments) != params.segments or receipt.ack.mark_commitment != mark_commitment(
            [s.commitment(params, j) if isinstance(s, Segment) else s for j, s in enumerate(segments)]):
        raise AccusationError("the codeword is not the one the recipient acknowledged")
    if looks is not None and len(looks) != params.segments:
        raise AccusationError("every dealer's number of this comparison is needed")
    if (false_accusation_bound(params, trials) if looks is None else whole_bound(params, trials // (2 * FIRST))) > false_rate:
        raise AccusationError("the committed parameters do not keep wrong accusations below the agreed rate")
    scores = tuple(score(params.part(params.bias, j), s.bits, params.part(found, j)) if isinstance(s, Segment) else 0
                   for j, s in enumerate(segments))
    named = [isinstance(s, Segment) and passes(params, j, s.bits, found, looks[j] if looks else 1) for j, s in enumerate(segments)]
    return (GUILTY if sum(named) > params.faulty else INCONCLUSIVE), scores
