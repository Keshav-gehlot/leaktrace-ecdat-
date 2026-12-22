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

Not here, because it is not decided or not built:
* values for the code length and Z. The caller supplies them; nothing in this module says
  which false-accusation rate they give.
* who holds a codeword and how it is opened (US-18). ``judge`` takes the codeword as given,
  so a "guilty" from it is worth no more than the evidence that this codeword was the
  accused person's.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass
from math import isqrt
from typing import Sequence

from .merkle import DEFAULT_HASHER, verify_inclusion
from .receipts import Receipt, _field

TAG = b"leaktrace/accusation/v1"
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
    threshold: int           # Z * SCALE
    salt: bytes

    def __post_init__(self) -> None:
        if not 1 <= len(self.bias) <= MAX_LEN or any(not 0 < p < P_ONE for p in self.bias):
            raise AccusationError("bias must be 1..2^20 integers strictly between 0 and 2^32")
        if self.coalition < 1 or not 0 < self.threshold < 2**63:
            raise AccusationError("coalition bound and threshold must be positive")
        if len(self.salt) != SALT_LEN:
            raise AccusationError("salt must be 32 bytes")

    def commitment(self) -> bytes:
        body = (TAG + b"/params" + _field(self.document_id) + _field(self.salt)
                + struct.pack(">QQQ", self.coalition, self.threshold, len(self.bias))
                + b"".join(struct.pack(">I", p) for p in self.bias))
        return hashlib.sha384(body).digest()

    def entry(self) -> bytes:
        """What goes into the log: the document and the commitment, not the parameters."""
        return TAG + b"/commit" + _field(self.document_id) + _field(self.commitment())


def parameters(document_id: bytes, coalition: int, bias: Sequence[int], threshold: int) -> Parameters:
    return Parameters(document_id, coalition, tuple(bias), threshold, secrets.token_bytes(SALT_LEN))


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
        q = p if y == 1 else P_ONE - p        # probability of the found symbol
        rare, common = isqrt((P_ONE - q) * SCALE * SCALE // q), isqrt(q * SCALE * SCALE // (P_ONE - q))
        total += rare if x == y else -common
    return total


def judge(params: Parameters, commit_index: int, commit_proof: Sequence[bytes], receipt: Receipt,
          tree_size: int, root: bytes, codeword: Sequence[int], found: Sequence[int | None],
          hasher=DEFAULT_HASHER) -> tuple[str, int]:
    """(verdict, score) under the opened parameters, or AccusationError if they were not fixed first.

    ``tree_size`` and ``root`` are those of a head the caller has already checked
    (``witness.verify_witnessed``), and ``receipt`` one checked with ``receipts.verify_logged``.
    The answer is "guilty" or "inconclusive", never "innocent".
    """
    if params.document_id != receipt.document_id:
        raise AccusationError("parameters are for another document")
    if not commit_index < receipt.log_index:
        raise AccusationError("parameters were not committed before the release")
    if not 0 <= commit_index < tree_size or not verify_inclusion(
            hasher(b"\x00" + params.entry()), commit_index, tree_size, list(commit_proof), root, hasher):
        raise AccusationError("opened parameters do not match the commitment in the log")
    s = score(params.bias, codeword, found)
    return (GUILTY if s > params.threshold else INCONCLUSIVE), s
