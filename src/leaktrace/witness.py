"""Signed tree heads (STHs) and k-of-n witness cosigning.

The log operator signs (tree size, root, time). A witness cosigns an STH only after it
has checked the operator's signature and, against the last head it cosigned, either a
consistency proof (the log only grew) or equality (same size, same root). So a witness
never cosigns a rollback or a fork, and a second root for a size it has already seen is
kept as equivocation evidence: two operator-signed heads that cannot both be honest.

A verifier accepts an STH when the operator signature holds and at least k distinct
known witnesses cosigned it. W4 in docs/NOVELTY.md needs n witnesses, k per head and at
most f Byzantine with 2k - n > f; ``quorum_ok`` checks that rule, nothing here proves it
sufficient. Witnesses can compare their notes without the operator (``Witness.compare``); availability and
recovery are not built yet.

Encoding and signatures reuse receipts.py (length-prefixed fields, ``Signer``,
``VERIFIERS``), so signature algorithms are swapped in one place (ML-DSA from pqcore).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, replace
from typing import Callable, Mapping, Sequence

from .merkle import DEFAULT_HASHER, verify_consistency
from .receipts import MAX_SIG, VERIFIERS, ReceiptError, Signer, _field, key_id

STH_TAG = b"leaktrace/sth/v1"
COSIG_TAG = b"leaktrace/cosig/v1"
SEEN_TAG = b"leaktrace/witness-seen/v1"


class WitnessError(ValueError):
    pass


class NoteError(ValueError):
    """Another witness's note is of no use. That says nothing about the log."""


class EquivocationError(WitnessError):
    """The operator signed two different roots for one tree size."""

    def __init__(self, seen: "SignedTreeHead", conflicting: "SignedTreeHead") -> None:
        super().__init__(f"two roots signed for tree size {seen.tree_size}")
        self.seen, self.conflicting = seen, conflicting


def _verify(alg: str, public_key: bytes, kid: bytes, message: bytes, signature: bytes) -> bool:
    verifier = VERIFIERS.get(alg)
    return verifier is not None and key_id(alg, public_key) == kid and verifier(public_key, message, signature)


@dataclass(frozen=True)
class SignedTreeHead:
    tree_size: int
    root: bytes
    timestamp: int   # Unix seconds, UTC
    alg: str
    key_id: bytes
    signature: bytes

    def body(self) -> bytes:
        if not (0 <= self.tree_size < 2**63 and 0 <= self.timestamp < 2**63):
            raise WitnessError("tree_size and timestamp must be non-negative 64-bit integers")
        return (STH_TAG + _field(self.alg.encode()) + _field(self.key_id) + _field(self.root)
                + struct.pack(">QQ", self.tree_size, self.timestamp))


@dataclass(frozen=True)
class Cosignature:
    alg: str
    key_id: bytes
    signature: bytes


def sign_tree_head(log, signer: Signer, timestamp: int) -> SignedTreeHead:
    unsigned = SignedTreeHead(log.size, log.root(), timestamp, signer.alg,
                              key_id(signer.alg, signer.public_key()), b"")
    return replace(unsigned, signature=signer.sign(unsigned.body()))


def verify_tree_head(sth: SignedTreeHead, log_public_key: bytes) -> bool:
    try:
        body = sth.body()
    except (WitnessError, ReceiptError):
        return False
    return _verify(sth.alg, log_public_key, sth.key_id, body, sth.signature)


def _cosig_message(sth: SignedTreeHead) -> bytes:
    return COSIG_TAG + _field(sth.body()) + _field(sth.signature, MAX_SIG)


def _seen_message(sth: SignedTreeHead, at: int) -> bytes:
    return SEEN_TAG + _field(_cosig_message(sth), MAX_SIG * 2) + at.to_bytes(8, "big")


def verify_seen(sth: SignedTreeHead, key: tuple[str, bytes], kid: bytes, at: int, signature: bytes) -> bool:
    """Did this witness say that it saw this head at this time, by its own clock? The time inside the head is the operator's."""
    return 0 <= at < 1 << 63 and _verify(key[0], key[1], kid, _seen_message(sth, at), signature)


class Witness:
    """Cosigns heads of one log. ``save`` is called with the witness before a cosignature
    leaves it and before an equivocation is raised, so a crash cannot make it forget either
    (see witness_state.py). Without ``save`` the state is in memory only."""

    def __init__(self, signer: Signer, log_public_key: bytes, hasher=DEFAULT_HASHER,
                 save: Callable[["Witness"], None] | None = None) -> None:
        self.signer, self.log_public_key, self.hasher = signer, log_public_key, hasher
        self.save = save or (lambda w: None)
        self.latest: SignedTreeHead | None = None
        self.evidence: list[tuple[SignedTreeHead, SignedTreeHead]] = []
        self.unproven: list[tuple[SignedTreeHead, SignedTreeHead]] = []     # the operator could not show that one grew out of the other
        self.peers: dict[str, str] = {}                                     # where a note comes from -> the key that signed the first one

    def cosign(self, sth: SignedTreeHead, consistency_proof: Sequence[bytes] = ()) -> Cosignature:
        if not verify_tree_head(sth, self.log_public_key):
            raise WitnessError("operator signature does not verify")
        last = self.latest
        if last is not None:
            if sth.tree_size < last.tree_size:
                raise WitnessError("rollback: tree is smaller than the last cosigned head")
            if sth.tree_size == last.tree_size:
                if sth.root != last.root:
                    if (last, sth) not in self.evidence:   # the same fork shown again is one piece of evidence
                        self.evidence.append((last, sth))
                    self.save(self)
                    raise EquivocationError(last, sth)
            elif last.tree_size == 0:
                pass   # every tree extends the empty tree
            elif not verify_consistency(last.tree_size, sth.tree_size, last.root, sth.root,
                                        consistency_proof, self.hasher):
                raise WitnessError("consistency proof from the last cosigned head fails")
        self.latest = sth
        self.save(self)
        return self._signed(sth)

    def seen(self, sth: SignedTreeHead, at: int) -> bytes:
        """Signed right after ``cosign``: this head was there at ``at``, the witness's own time."""
        if self.latest != sth:
            raise WitnessError("this witness did not just sign that head")
        return self.signer.sign(_seen_message(sth, at))

    def _signed(self, sth: SignedTreeHead) -> Cosignature:
        return Cosignature(self.signer.alg, key_id(self.signer.alg, self.signer.public_key()),
                           self.signer.sign(_cosig_message(sth)))

    # --- comparing notes: a server that shows different witnesses different logs is found without asking it (witness_state.py) ---
    def _two_histories(self, a: SignedTreeHead, b: SignedTreeHead) -> None:
        if (a, b) not in self.evidence and (b, a) not in self.evidence:
            self.evidence.append((a, b))
        self.save(self)
        raise EquivocationError(a, b)

    def compare(self, other: SignedTreeHead, evidence: Sequence[tuple[SignedTreeHead, SignedTreeHead]] = (),
                prove: Callable[[int, int], Sequence[bytes] | None] = lambda first, second: None) -> None:
        """Another witness's newest head against this one's. Both carry the operator's signature, so two that do not fit are
        proof, whoever brought them. ``prove`` fetches the consistency proof between two sizes; None: the operator has none."""
        if not all(verify_tree_head(h, self.log_public_key) for pair in evidence for h in pair) or not verify_tree_head(other, self.log_public_key):
            raise NoteError("a head in this note was not signed by this log")
        for a, b in evidence:
            if a.tree_size == b.tree_size and a.root != b.root:
                self._two_histories(a, b)
        mine = self.latest
        if mine is None or not mine.tree_size or not other.tree_size:
            return
        if mine.tree_size == other.tree_size:
            if mine.root != other.root:
                self._two_histories(mine, other)
            return
        a, b = sorted((mine, other), key=lambda h: h.tree_size)
        proof = prove(a.tree_size, b.tree_size)
        if proof is None or not verify_consistency(a.tree_size, b.tree_size, a.root, b.root, proof, self.hasher):
            if (a, b) not in self.unproven:
                self.unproven.append((a, b))
            self.save(self)
            raise WitnessError(f"the log cannot show that its state with {b.tree_size} entries grew out of the one with {a.tree_size}")


def quorum_ok(n: int, k: int, f: int) -> bool:
    """Parameter rule from NOVELTY.md W4: 1 <= k <= n, 0 <= f, and 2k - n > f."""
    return 1 <= k <= n and f >= 0 and 2 * k - n > f


def verify_witnessed(sth: SignedTreeHead, log_public_key: bytes, cosignatures: Sequence[Cosignature],
                     witness_keys: Mapping[bytes, tuple[str, bytes]], k: int) -> bool:
    """Operator signature valid and >= k distinct known witnesses cosigned this head.

    ``witness_keys`` maps key ID -> (alg, public key). Unknown keys, bad signatures and
    repeats from one witness do not count.
    """
    if k < 1 or k > len(witness_keys) or not verify_tree_head(sth, log_public_key):
        return False
    message, good = _cosig_message(sth), set()
    for c in cosignatures:
        known = witness_keys.get(c.key_id)
        if known and known[0] == c.alg and _verify(c.alg, known[1], c.key_id, message, c.signature):
            good.add(c.key_id)
    return len(good) >= k
