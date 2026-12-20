"""pqcore: the post-quantum primitives LeakTrace signs and wraps keys with.

- ML-DSA (FIPS 204) signs receipts, tree heads, cosignatures and CBOMs.
- ML-KEM (FIPS 203) agrees a shared secret with the recipient; HKDF-SHA-256 (RFC 5869)
  turns it into a 256-bit key-encryption key; AES-256-GCM wraps the document key under
  it (a KEM-DEM key wrap).

Parameter sets: ML-DSA-65 + ML-KEM-768 (NIST security category 3) is the project default
fixed in the project brief; ML-DSA-87 + ML-KEM-1024 (category 5, the sizes NSA's CNSA 2.0
suite names) is also supported. Which one the paper uses is Keshav's decision.

The primitives come from the ``cryptography`` library (OpenSSL backend), not from code
written here. tests/test_pqcore.py checks them against NIST's ACVP vectors
(tests/fixtures/acvp/, see scripts/fetch_acvp.py).

Not claimed: side-channel resistance beyond what OpenSSL provides; a hybrid with a
classical KEM (a design choice for later, see AUTOPILOT); key storage or rotation.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WRAP_INFO = b"leaktrace/keywrap/v1"

# name -> (private key class, public key class, public key bytes, signature bytes); FIPS 204 Table 2
DSA = {
    "ml-dsa-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    "ml-dsa-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}
# name -> (private key class, public key class, encapsulation key bytes, ciphertext bytes); FIPS 203 Table 3
KEM = {
    "ml-kem-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088),
    "ml-kem-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568),
}
DEFAULT_DSA, DEFAULT_KEM = "ml-dsa-65", "ml-kem-768"


class PQError(ValueError):
    pass


class MLDSASigner:
    """Implements receipts.Signer. ``seed`` (32 bytes, FIPS 204 ξ) gives a deterministic key."""

    def __init__(self, alg: str = DEFAULT_DSA, seed: bytes | None = None) -> None:
        if alg not in DSA:
            raise PQError(f"unknown ML-DSA parameter set {alg!r}")
        self.alg = alg
        sk_cls = DSA[alg][0]
        self._sk = sk_cls.from_seed_bytes(seed) if seed is not None else sk_cls.generate()

    def public_key(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)


def _dsa_verifier(alg: str):
    _, pk_cls, pk_len, sig_len = DSA[alg]

    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != pk_len or len(signature) != sig_len:
            return False
        try:
            pk_cls.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False
    return verify


DSA_VERIFIERS = {alg: _dsa_verifier(alg) for alg in DSA}


@dataclass(frozen=True)
class WrappedKey:
    alg: str
    kem_ciphertext: bytes
    nonce: bytes
    ciphertext: bytes   # AES-256-GCM(document key) including the 16-byte tag


class Recipient:
    """Holds an ML-KEM decapsulation key. ``seed`` (64 bytes, d || z) gives a deterministic key."""

    def __init__(self, alg: str = DEFAULT_KEM, seed: bytes | None = None) -> None:
        if alg not in KEM:
            raise PQError(f"unknown ML-KEM parameter set {alg!r}")
        self.alg = alg
        sk_cls = KEM[alg][0]
        self._dk = sk_cls.from_seed_bytes(seed) if seed is not None else sk_cls.generate()

    def public_key(self) -> bytes:
        return self._dk.public_key().public_bytes_raw()

    def unwrap(self, wrapped: WrappedKey, aad: bytes) -> bytes:
        if wrapped.alg != self.alg or len(wrapped.kem_ciphertext) != KEM[self.alg][3] or len(wrapped.nonce) != 12:
            raise PQError("malformed wrapped key")
        shared = self._dk.decapsulate(wrapped.kem_ciphertext)
        try:
            return AESGCM(_kek(self.alg, shared, wrapped.kem_ciphertext)).decrypt(
                wrapped.nonce, wrapped.ciphertext, _aad(aad))
        except InvalidTag:
            raise PQError("key unwrap failed (wrong recipient, or ciphertext or context changed)") from None


def _lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _kek(alg: str, shared: bytes, kem_ciphertext: bytes) -> bytes:
    # Parameter set and KEM ciphertext go into info, binding the key-encryption key to its encapsulation.
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=WRAP_INFO + _lp(alg.encode()) + _lp(kem_ciphertext)).derive(shared)


def _aad(aad: bytes) -> bytes:
    return WRAP_INFO + _lp(aad)


def wrap(recipient_public_key: bytes, document_key: bytes, aad: bytes, alg: str = DEFAULT_KEM) -> WrappedKey:
    """Wrap ``document_key`` so only the holder of the matching ML-KEM key can open it.

    ``aad`` binds the wrap to its context (the gate passes the receipt body), so a wrapped
    key cannot be replayed for another receipt.
    """
    if alg not in KEM:
        raise PQError(f"unknown ML-KEM parameter set {alg!r}")
    _, pk_cls, ek_len, _ = KEM[alg]
    if len(recipient_public_key) != ek_len:
        raise PQError(f"recipient key is not an {alg} encapsulation key")
    try:
        ek = pk_cls.from_public_bytes(recipient_public_key)
    except ValueError:
        raise PQError("recipient key fails the FIPS 203 encapsulation-key check") from None
    shared, kem_ct = ek.encapsulate()
    nonce = os.urandom(12)
    return WrappedKey(alg, kem_ct, nonce, AESGCM(_kek(alg, shared, kem_ct)).encrypt(nonce, document_key, _aad(aad)))
