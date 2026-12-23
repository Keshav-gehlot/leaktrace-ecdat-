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
  5. the inclusion proof places this exact receipt at that index under the STH's root;
  6. when the gate knows the enrolled recipient keys: the recipient acknowledged this release.

So a key is only released for a release event that is publicly logged and witnessed:
the distributor cannot hand out a key "off the books", and a recipient cannot get a key
with a forged or unlogged receipt.

Each refusal names the first failed check (``GateRefused.reason``), so tests can assert
that each check, on its own, stops a release.

``release_wrapped`` returns the key wrapped to the recipient's ML-KEM key (pqcore), bound to
the receipt body, so the key never travels in the clear and a wrap cannot be replayed for
another receipt. It always needs check 6, and it wraps only to the ML-KEM key the recipient
named in the acknowledgement: whoever relays the request cannot swap in a key of their own.

How often one release may be collected, and the record of it, is kept by the server (keyrequests.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, Mapping, Sequence

from .merkle import DEFAULT_HASHER, verify_inclusion
from .pqcore import DEFAULT_KEM, WrappedKey, wrap
from .receipts import Receipt, key_id, verify_acknowledged, verify_signature
from .witness import Cosignature, SignedTreeHead, verify_witnessed

REASONS = (
    "receipt signature does not verify",
    "unknown document",
    "tree head is not witnessed by a quorum",
    "receipt index is outside the witnessed tree",
    "receipt is not included in the witnessed tree",
    "recipient did not acknowledge this release",
    "delivery key is not the one the recipient acknowledged",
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
    recipient_keys: Mapping[bytes, tuple[str, bytes]] | None = None   # enrolled: key ID -> (alg, public key)

    def steps(self, req: ReleaseRequest) -> Iterator[tuple[str, bool]]:
        """Each check in turn with its result, up to and including the first that fails."""
        r, sth = req.receipt, req.sth
        for reason, test in zip(REASONS, (
                lambda: verify_signature(r, self.distributor_public_key),
                lambda: r.document_id in self.document_keys,
                lambda: verify_witnessed(sth, self.log_public_key, req.cosignatures, self.witness_keys, self.k),
                lambda: 0 <= r.log_index < sth.tree_size,
                lambda: verify_inclusion(self.hasher(b"\x00" + r.entry()), r.log_index, sth.tree_size, list(req.inclusion_proof),
                                         sth.root, self.hasher),
                lambda: self.recipient_keys is None or verify_acknowledged(r, self.recipient_keys))):
            ok = bool(test())
            yield reason, ok
            if not ok:
                return

    def check(self, req: ReleaseRequest) -> None:
        """Raises GateRefused with the first failed check; returns None if all pass."""
        for reason, ok in self.steps(req):
            if not ok:
                raise GateRefused(reason)

    def release(self, req: ReleaseRequest) -> bytes:
        """The document key, only if ``check`` passes."""
        self.check(req)
        return self.document_keys[req.receipt.document_id]

    def release_wrapped(self, req: ReleaseRequest, recipient_public_key: bytes, alg: str = DEFAULT_KEM) -> WrappedKey:
        """The document key wrapped to the recipient (ML-KEM + HKDF + AES-256-GCM), only if ``check``
        passes and the recipient asked for delivery to exactly this key."""
        document_key = self.release(req)
        if self.recipient_keys is None:   # nobody told this gate who the recipients are
            raise GateRefused(REASONS[5])
        if key_id(alg, recipient_public_key) != req.receipt.ack.delivery_key_id:
            raise GateRefused(REASONS[6])
        return wrap(recipient_public_key, document_key, req.receipt.body(), alg)
