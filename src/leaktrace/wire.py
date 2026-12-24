"""What the server and the programs on people's computers both need: errors, sealed bytes and the JSON forms of signed objects.

The device app is packed without the server's pages, and central.py does not load without them. So nothing the app uses
may import it: tests/test_fetch.py runs the app's side with the server's modules blocked."""

from __future__ import annotations

import hashlib
import json
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .receipts import Acknowledgement, Receipt
from .witness import Cosignature, SignedTreeHead

MAX_SKEW = 300   # seconds a person's clock may differ when they sign for a release


class CentralError(ValueError):
    pass


class AccessDenied(PermissionError):
    pass


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, sealed: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], aad)


ENTRY_TAG = b"leaktrace/central/event/v2"


def entry_bytes(salt: bytes, kind: str, at: int, account_id, device_id, doc_id, detail: dict, state: str | None = None) -> bytes:
    """What the log holds for a record: a salted hash, so that erasing the record leaves nothing that could be guessed."""
    body = json.dumps({"kind": kind, "at": at, "account_id": account_id, "device_id": device_id,
                       "doc_id": doc_id, "detail": detail} | ({"state": state} if state else {}), sort_keys=True, separators=(",", ":"))
    return ENTRY_TAG + hashlib.sha384(ENTRY_TAG + salt + body.encode()).digest()


# --- JSON forms of the signed objects -------------------------------------------
def sth_json(s: SignedTreeHead) -> dict:
    return {"tree_size": s.tree_size, "root": s.root.hex(), "timestamp": s.timestamp, "alg": s.alg,
            "key_id": s.key_id.hex(), "signature": s.signature.hex()}


def sth_from(d: dict) -> SignedTreeHead:
    return SignedTreeHead(int(d["tree_size"]), bytes.fromhex(d["root"]), int(d["timestamp"]), str(d["alg"]),
                          bytes.fromhex(d["key_id"]), bytes.fromhex(d["signature"]))


def cosig_json(c: Cosignature) -> dict:
    return {"alg": c.alg, "key_id": c.key_id.hex(), "signature": c.signature.hex()}


def cosig_from(d: dict) -> Cosignature:
    return Cosignature(str(d["alg"]), bytes.fromhex(d["key_id"]), bytes.fromhex(d["signature"]))


_ACK_BYTES = ("key_id", "delivery_key_id", "mark_commitment", "signature")


def ack_json(a: Acknowledgement) -> dict:
    return {"alg": a.alg} | {f: getattr(a, f).hex() for f in _ACK_BYTES}


def ack_from(d: dict) -> Acknowledgement:
    return Acknowledgement(str(d["alg"]), *(bytes.fromhex(d[f]) for f in _ACK_BYTES))


def receipt_json(r: Receipt) -> dict:
    return {"document_id": r.document_id.decode(), "session_id": r.session_id.decode(), "issued_at": r.issued_at,
            "log_index": r.log_index, "alg": r.alg, "key_id": r.key_id.hex(), "signature": r.signature.hex()} | (
            {"ack": ack_json(r.ack)} if r.ack else {})


def receipt_from(d: dict) -> Receipt:
    return Receipt(d["document_id"].encode(), d["session_id"].encode(), int(d["issued_at"]), int(d["log_index"]),
                   d["alg"], bytes.fromhex(d["key_id"]), bytes.fromhex(d["signature"]),
                   ack_from(d["ack"]) if d.get("ack") else None)


ENROL_TAG = b"leaktrace/enrol-keys/v1"


def enrol_message(alg: str, public_key: bytes, kem_alg: str, kem_key: bytes) -> bytes:
    """What a person signs to show the two keys are theirs: the signing key and the delivery key."""
    return ENROL_TAG + b"".join(len(x).to_bytes(4, "big") + x for x in (alg.encode(), public_key, kem_alg.encode(), kem_key))
