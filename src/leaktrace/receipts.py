"""Per-session signed release receipts, logged in the Merkle log.

A receipt states: document D was released in session S at time T, and the receipt is
entry I of the log. The distributor signs it, appends the signed receipt to the log,
and anyone holding the public key, the receipt and an inclusion proof can check both.

Who says what: on its own the distributor's signature proves only what the distributor claims.
An ``Acknowledgement`` is the recipient's part: signed with the recipient's own enrolled key,
it names the document, session, time, distributor, the key the document will be delivered to,
and a commitment to the recipient's mark. A receipt that carries one (encoding v2) is evidence
that the holder of that key accepted that copy. A receipt without one (encoding v1, still valid
and byte-for-byte unchanged) records a release and must not be used to accuse anybody:
``gate.release_wrapped`` and ``accusation.judge`` refuse it. The central server issues v2 to
people who enrolled their own keys (``leaktrace keys``, then ``leaktrace open --keys``) and v1 to
everybody else: a browser holds no signing key, and the server signing for people would be
exactly the framing this is meant to rule out.

Limits: an acknowledgement points at a key, not at a person, and is worth as much as the
enrolment that ties the two together, which must be outside the distributor's control. It does
not cover the log index, which the distributor assigns afterwards.

Encoding: a fixed domain-separation tag, then every field as a 4-byte big-endian length
followed by its bytes, so no two different receipts share an encoding (unlike ad-hoc
string joins). The signature covers the body; the log entry is body || signature block.

Signatures sit behind ``Signer`` / ``VERIFIERS``; the signers are ML-DSA-87 (default) or
ML-DSA-65 from pqcore. The Ed25519 placeholder used until 20 Dec 2026 is gone.

Not decided here (see AUTOPILOT queue): whether document/session IDs may appear in the
clear in a public log, or only as commitments opened at accusation time.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, replace
from typing import Callable, Mapping, Protocol, Sequence

from .merkle import DEFAULT_HASHER, MerkleLog, verify_inclusion
from .pqcore import DSA_VERIFIERS

TAG = b"leaktrace/receipt/v1"
TAG_ACKED = b"leaktrace/receipt/v2"
ACK_TAG = b"leaktrace/ack/v1"
MAX_FIELD = 1024  # bytes per ID field; receipts are small, oversized input is a bug
MAX_SIG = 8192    # signatures: ML-DSA-87 is 4627 bytes (FIPS 204)


class ReceiptError(ValueError):
    pass


def _field(b: bytes, limit: int = MAX_FIELD) -> bytes:
    if not isinstance(b, bytes):
        raise ReceiptError("fields must be bytes")
    if len(b) > limit:
        raise ReceiptError("field too long")
    return struct.pack(">I", len(b)) + b


class Signer(Protocol):
    alg: str

    def public_key(self) -> bytes: ...

    def sign(self, message: bytes) -> bytes: ...


KEY_ID_LEN = 48  # SHA-384 digest


def key_id(alg: str, public_key: bytes) -> bytes:
    """Names a key independently of where it is stored: SHA-384(alg || 0x00 || key).

    SHA-384, like the log (merkle.DEFAULT_HASHER), so that framing through a key-ID
    collision costs as much as a log collision: generic quantum collision search is about
    2^128 for 384 bits but about 2^85 for 256 bits (AUTOPILOT item, 21 Dec 2026). Records
    made with the SHA-256 key IDs used before then carry a 32-byte ID and no longer verify.
    """
    return hashlib.sha384(alg.encode() + b"\x00" + public_key).digest()


VERIFIERS: dict[str, Callable[[bytes, bytes, bytes], bool]] = dict(DSA_VERIFIERS)


@dataclass(frozen=True)
class Acknowledgement:
    """The recipient's signature over one release; see the module docstring."""
    alg: str
    key_id: bytes            # the recipient's enrolled signing key
    delivery_key_id: bytes   # key_id() of the ML-KEM key the document key will be wrapped to
    mark_commitment: bytes   # accusation.mark_commitment of the recipient's codeword, b"" if unmarked
    signature: bytes = b""

    def fields(self) -> bytes:
        return (_field(self.alg.encode()) + _field(self.key_id) + _field(self.delivery_key_id)
                + _field(self.mark_commitment))

    def message(self, document_id: bytes, session_id: bytes, issued_at: int, distributor_key_id: bytes) -> bytes:
        if not 0 <= issued_at < 2**63:
            raise ReceiptError("issued_at must be a non-negative 64-bit integer")
        return (ACK_TAG + _field(document_id) + _field(session_id) + struct.pack(">Q", issued_at)
                + _field(distributor_key_id) + self.fields())


def acknowledge(signer: Signer, document_id: bytes, session_id: bytes, issued_at: int, distributor_key_id: bytes,
                delivery_alg: str, delivery_key: bytes, mark_commitment: bytes = b"") -> Acknowledgement:
    """Run by the recipient, on the recipient's device, before the receipt is issued."""
    ack = Acknowledgement(signer.alg, key_id(signer.alg, signer.public_key()),
                          key_id(delivery_alg, delivery_key), mark_commitment)
    return replace(ack, signature=signer.sign(ack.message(document_id, session_id, issued_at, distributor_key_id)))


@dataclass(frozen=True)
class Receipt:
    document_id: bytes
    session_id: bytes
    issued_at: int   # Unix seconds, UTC
    log_index: int
    alg: str
    key_id: bytes
    signature: bytes
    ack: Acknowledgement | None = None

    def body(self) -> bytes:
        """The signed bytes."""
        if not (0 <= self.issued_at < 2**63 and 0 <= self.log_index < 2**63):
            raise ReceiptError("issued_at and log_index must be non-negative 64-bit integers")
        body = (_field(self.alg.encode()) + _field(self.key_id) + _field(self.document_id)
                + _field(self.session_id) + struct.pack(">QQ", self.issued_at, self.log_index))
        if self.ack is None:
            return TAG + body
        return TAG_ACKED + body + self.ack.fields() + _field(self.ack.signature, MAX_SIG)

    def entry(self) -> bytes:
        """The bytes appended to the log."""
        return self.body() + _field(self.signature, MAX_SIG)


def issue(log: MerkleLog, signer: Signer, document_id: bytes, session_id: bytes, issued_at: int,
          ack: Acknowledgement | None = None, recipient_key: bytes = b"") -> Receipt:
    """Signs a receipt for the next log index and appends it.

    With ``ack``, the recipient's signature is checked under ``recipient_key`` first, so an
    acknowledgement of another document, session, time or distributor never reaches the log.

    ponytail: assumes a single writer per log; concurrent issuers need a lock around
    read-size/append, or the index check below raises.
    """
    unsigned = Receipt(document_id, session_id, issued_at, log.size, signer.alg,
                       key_id(signer.alg, signer.public_key()), b"", ack)
    if ack is not None and not verify_acknowledged(unsigned, {ack.key_id: (ack.alg, recipient_key)}):
        raise ReceiptError("the recipient's acknowledgement does not verify for this release")
    receipt = replace(unsigned, signature=signer.sign(unsigned.body()))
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


def verify_acknowledged(receipt: Receipt, recipient_keys: Mapping[bytes, tuple[str, bytes]]) -> bool:
    """True only if an enrolled recipient key signed exactly this release.

    ``recipient_keys`` maps key ID -> (alg, public key), from the enrolment records and not from
    the distributor. This checks the recipient's part only; use it next to ``verify_logged``."""
    ack = receipt.ack
    alg, public_key = recipient_keys.get(ack.key_id, (None, b"")) if ack else (None, b"")
    verifier = VERIFIERS.get(alg)
    if verifier is None or alg != ack.alg or key_id(alg, public_key) != ack.key_id:
        return False
    try:
        message = ack.message(receipt.document_id, receipt.session_id, receipt.issued_at, receipt.key_id)
    except ReceiptError:
        return False
    return verifier(public_key, message, ack.signature)


def verify_logged(receipt: Receipt, public_key: bytes, tree_size: int, proof: Sequence[bytes],
                  root: bytes, hasher=DEFAULT_HASHER) -> bool:
    """Signature valid AND the receipt is entry ``log_index`` of the tree with this root."""
    if not verify_signature(receipt, public_key):
        return False
    leaf = hasher(b"\x00" + receipt.entry())
    return verify_inclusion(leaf, receipt.log_index, tree_size, proof, root, hasher)
