"""Key-release gate: hand out a document key only against verifiable release evidence.

A recipient asks for the key of document D and presents:
  - the signed receipt for D (issued by the distributor),
  - a signed tree head (STH) of the log, cosigned by witnesses,
  - an inclusion proof showing the receipt is an entry of the tree that STH commits to.

The gate refuses unless every check passes:
  1. the receipt's signature verifies under the distributor key;
  2. the receipt is for a document this gate holds a key for;
  3. the STH carries a valid log-operator signature and >= k distinct known witness
     cosignatures;
  4. the receipt's log index lies inside the STH's tree;
  5. the inclusion proof places this exact receipt at that index under the STH's root.

So a key is only released for a release event that is publicly logged and witnessed:
the distributor cannot hand out a key "off the books", and a recipient cannot get a key
with a forged or unlogged receipt.

Each refusal names the first failed check (``GateRefused.reason``), so tests can assert
that each check, on its own, stops a release.

``release_wrapped`` returns the key wrapped to the recipient's ML-KEM key (pqcore), bound to
the receipt body, so the key never travels in the clear and a wrap cannot be replayed for
another receipt.

Not here yet (AUTOPILOT queue): binding the recipient key to the session inside the receipt,
replay limits per session, and persistence of what was released.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Sequence

from .merkle import DEFAULT_HASHER, verify_inclusion
from .pqcore import DEFAULT_KEM, WrappedKey, wrap
from .receipts import Receipt, verify_signature
from .witness import Cosignature, SignedTreeHead, verify_witnessed

REASONS = (
    "receipt signature does not verify",
    "unknown document",
    "tree head is not witnessed by a quorum",
    "receipt index is outside the witnessed tree",
    "receipt is not included in the witnessed tree",
)


class GateRefused(PermissionError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ReleaseRequest:
    receipt: Receipt
    sth: SignedTreeHead
    cosignatures: Sequence[Cosignature]
    inclusion_proof: Sequence[bytes]


@dataclass
class KeyReleaseGate:
    distributor_public_key: bytes
    log_public_key: bytes
    witness_keys: Mapping[bytes, tuple[str, bytes]]   # key ID -> (alg, public key)
    k: int
    document_keys: Mapping[bytes, bytes] = field(default_factory=dict)
    hasher: object = DEFAULT_HASHER

    def check(self, req: ReleaseRequest) -> None:
        """Raises GateRefused with the first failed check; returns None if all pass."""
        r, sth = req.receipt, req.sth
        if not verify_signature(r, self.distributor_public_key):
            raise GateRefused(REASONS[0])
        if r.document_id not in self.document_keys:
            raise GateRefused(REASONS[1])
        if not verify_witnessed(sth, self.log_public_key, req.cosignatures, self.witness_keys, self.k):
            raise GateRefused(REASONS[2])
        if not 0 <= r.log_index < sth.tree_size:
            raise GateRefused(REASONS[3])
        leaf = self.hasher(b"\x00" + r.entry())
        if not verify_inclusion(leaf, r.log_index, sth.tree_size, list(req.inclusion_proof),
                                sth.root, self.hasher):
            raise GateRefused(REASONS[4])

    def release(self, req: ReleaseRequest) -> bytes:
        """The document key, only if ``check`` passes."""
        self.check(req)
        return self.document_keys[req.receipt.document_id]

    def release_wrapped(self, req: ReleaseRequest, recipient_public_key: bytes, alg: str = DEFAULT_KEM) -> WrappedKey:
        """The document key wrapped to the recipient (ML-KEM + HKDF + AES-256-GCM), only if ``check`` passes."""
        return wrap(recipient_public_key, self.release(req), req.receipt.body(), alg)
