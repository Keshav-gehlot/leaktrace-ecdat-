"""Per-session signed release receipts, logged in the Merkle log.

A receipt states: document D was released in session S at time T, and the receipt is
entry I of the log. The distributor signs it, appends the signed receipt to the log,
and anyone holding the public key, the receipt and an inclusion proof can check both.

Encoding: a fixed domain-separation tag, then every field as a 4-byte big-endian length
followed by its bytes, so no two different receipts share an encoding (unlike ad-hoc
string joins). The signature covers the body; the log entry is body || signature block.

Signatures sit behind ``Signer`` / ``VERIFIERS`` so Ed25519 (a placeholder, NOT
post-quantum) can be swapped for ML-DSA-65 once pqcore lands without touching receipts.

Not decided here (see AUTOPILOT queue): whether document/session IDs may appear in the
clear in a public log, or only as commitments opened at accusation time.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Callable, Protocol, Sequence

from .merkle import MerkleLog, sha256, verify_inclusion

TAG = b"leaktrace/receipt/v1"
MAX_FIELD = 1024  # bytes per ID field; receipts are small, oversized input is a bug


class ReceiptError(ValueError):
    pass


def _field(b: bytes) -> bytes:
    if not isinstance(b, bytes):
        raise ReceiptError("fields must be bytes")
    if len(b) > MAX_FIELD:
        raise ReceiptError("field too long")
    return struct.pack(">I", len(b)) + b


class Signer(Protocol):
    alg: str

    def public_key(self) -> bytes: ...

    def sign(self, message: bytes) -> bytes: ...


def key_id(alg: str, public_key: bytes) -> bytes:
    """Names a key independently of where it is stored: SHA-256(alg || 0x00 || key)."""
    return hashlib.sha256(alg.encode() + b"\x00" + public_key).digest()


class Ed25519Signer:
    """Placeholder signer (classical). Replace with ML-DSA-65 from pqcore."""

    alg = "ed25519"

    def __init__(self, private_key=None) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self._sk = private_key or Ed25519PrivateKey.generate()

    def public_key(self) -> bytes:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)


def _verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


VERIFIERS: dict[str, Callable[[bytes, bytes, bytes], bool]] = {"ed25519": _verify_ed25519}


@dataclass(frozen=True)
class Receipt:
    document_id: bytes
    session_id: bytes
    issued_at: int   # Unix seconds, UTC
    log_index: int
    alg: str
    key_id: bytes
    signature: bytes

    def body(self) -> bytes:
        """The signed bytes."""
        if not (0 <= self.issued_at < 2**63 and 0 <= self.log_index < 2**63):
            raise ReceiptError("issued_at and log_index must be non-negative 64-bit integers")
        return (TAG + _field(self.alg.encode()) + _field(self.key_id) + _field(self.document_id)
                + _field(self.session_id) + struct.pack(">QQ", self.issued_at, self.log_index))

    def entry(self) -> bytes:
        """The bytes appended to the log."""
        return self.body() + _field(self.signature)


def issue(log: MerkleLog, signer: Signer, document_id: bytes, session_id: bytes, issued_at: int) -> Receipt:
    """Signs a receipt for the next log index and appends it.

    ponytail: assumes a single writer per log; concurrent issuers need a lock around
    read-size/append, or the index check below raises.
    """
    unsigned = Receipt(document_id, session_id, issued_at, log.size, signer.alg,
                       key_id(signer.alg, signer.public_key()), b"")
    receipt = Receipt(**{**unsigned.__dict__, "signature": signer.sign(unsigned.body())})
    if log.append(receipt.entry()) != receipt.log_index:
        raise ReceiptError("log index changed during issue")
    return receipt


def verify_signature(receipt: Receipt, public_key: bytes) -> bool:
    """True only if the key matches the receipt's key ID and the signature verifies."""
    verifier = VERIFIERS.get(receipt.alg)
    if verifier is None or key_id(receipt.alg, public_key) != receipt.key_id:
        return False
    try:
        body = receipt.body()
    except ReceiptError:
        return False
    return verifier(public_key, body, receipt.signature)


def verify_logged(receipt: Receipt, public_key: bytes, tree_size: int, proof: Sequence[bytes],
                  root: bytes, hasher=sha256) -> bool:
    """Signature valid AND the receipt is entry ``log_index`` of the tree with this root."""
    if not verify_signature(receipt, public_key):
        return False
    leaf = hasher(b"\x00" + receipt.entry())
    return verify_inclusion(leaf, receipt.log_index, tree_size, proof, root, hasher)
