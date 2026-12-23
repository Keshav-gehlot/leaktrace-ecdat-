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

Not here: the choice of code length (scripts/accusation_experiment.py measures what lengths
achieve), and reading the symbols out of a leaked copy (that is the watermark's decoder).
"""

from __future__ import annotations

import hashlib
import math
import secrets
import struct
from dataclasses import dataclass
from math import isqrt
from typing import Mapping, Sequence

from .merkle import DEFAULT_HASHER, verify_inclusion
from .receipts import Receipt, _field, verify_acknowledged

TAG = b"leaktrace/accusation/v2"
P_ONE = 1 << 32          # bias p_i is stored as an integer p_i / 2^32, strictly between 0 and 1
SCALE = 1 << 32          # score unit: a score of 1.0 is SCALE
SALT_LEN = 32
MAX_LEN = 1 << 20
GUILTY, INCONCLUSIVE = "guilty", "inconclusive"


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

    def __post_init__(self) -> None:
        if not 1 <= len(self.bias) <= MAX_LEN or any(not 0 < p < P_ONE for p in self.bias):
            raise AccusationError("bias must be 1..2^20 integers strictly between 0 and 2^32")
        if self.coalition < 1 or not 0 < self.threshold < 2**63:
            raise AccusationError("coalition bound and threshold must be positive")
        if len(self.salt) != SALT_LEN:
            raise AccusationError("salt must be 32 bytes")
        if self.faulty < 0 or self.segments < (self.coalition + 1) * self.faulty + 1 or len(self.bias) % self.segments:
            raise AccusationError("need at least (coalition + 1) * faulty + 1 segments of equal length")

    def part(self, sequence: Sequence, index: int) -> Sequence:
        """Segment ``index`` of anything as long as the codeword."""
        if not 0 <= index < self.segments or len(sequence) != len(self.bias):
            raise AccusationError("no such segment, or a sequence of another length than the codeword")
        n = len(self.bias) // self.segments
        return sequence[index * n:(index + 1) * n]

    def commitment(self) -> bytes:
        body = (TAG + b"/params" + _field(self.document_id) + _field(self.salt)
                + struct.pack(">QQQQQ", self.coalition, self.threshold, self.segments, self.faulty, len(self.bias))
                + b"".join(struct.pack(">I", p) for p in self.bias))
        return hashlib.sha384(body).digest()

    def entry(self) -> bytes:
        """What goes into the log: the document and the commitment, not the parameters."""
        return TAG + b"/commit" + _field(self.document_id) + _field(self.commitment())


def parameters(document_id: bytes, coalition: int, bias: Sequence[int], threshold: int,
               segments: int = 1, faulty: int = 0) -> Parameters:
    return Parameters(document_id, coalition, tuple(bias), threshold, secrets.token_bytes(SALT_LEN), segments, faulty)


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


def false_accusation_bound(params: Parameters, trials: int = 1) -> float:
    """Upper bound on the chance that a verdict ever names somebody whose codeword was not used.

    ``trials`` is how many (codeword, found symbols) pairs an adversary gets to try: with R logged
    receipts for the document and L copies judged, 2 * R * L. The 2 is for the one thing a
    distributor may see before choosing the copy, whether the recipient reported success or
    failure on opening (docs/paper/EMBEDDING_PROTOCOL.md)."""
    if trials < 1:
        raise AccusationError("trials must be at least 1")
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
    n, target = len(bias) // segments, math.log(trials * segments / false_rate) + 1e-6
    ks = [_log_mgf(bias[j * n:(j + 1) * n]) for j in range(segments)]
    return math.ceil(max(_minimise(lambda t, k=k: (k(t) + target) / t) for k in ks) * SCALE)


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
          hasher=DEFAULT_HASHER) -> tuple[str, tuple[int, ...]]:
    """(verdict, score of each segment), or AccusationError if the evidence does not hold together.

    ``tree_size`` and ``root`` are those of a head the caller has already checked
    (``witness.verify_witnessed``), and ``receipt`` one checked with ``receipts.verify_logged``.
    ``segments`` holds the opened segments, or only the commitment where nobody opened one: that
    segment scores 0. ``recipient_keys`` are the enrolled keys; ``trials`` and ``false_rate`` as in
    ``false_accusation_bound``. The answer is "guilty" or "inconclusive", never "innocent".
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
    if false_accusation_bound(params, trials) > false_rate:
        raise AccusationError("the committed parameters do not keep wrong accusations below the agreed rate")
    scores = tuple(score(params.part(params.bias, j), s.bits, params.part(found, j)) if isinstance(s, Segment) else 0
                   for j, s in enumerate(segments))
    return (GUILTY if sum(s > params.threshold for s in scores) > params.faulty else INCONCLUSIVE), scores
