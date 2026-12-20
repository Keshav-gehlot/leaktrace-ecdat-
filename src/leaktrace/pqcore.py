"""pqcore: the post-quantum primitives LeakTrace signs and wraps keys with.

- ML-DSA (FIPS 204) signs receipts, tree heads, cosignatures and CBOMs.
- SLH-DSA (FIPS 205, hash-based) signs evidence-renewal batches (renewal.py), so renewed
  evidence rests on hash functions only, not on the lattice assumptions ML-DSA uses.
- ML-KEM (FIPS 203) agrees a shared secret with the recipient; HKDF-SHA-256 (RFC 5869)
  turns it into a 256-bit key-encryption key; AES-256-GCM wraps the document key under
  it (a KEM-DEM key wrap).

Parameter sets (Keshav, 20 Dec 2026): the paper and the defaults use NIST security
category 5 throughout: ML-DSA-87, ML-KEM-1024 and SLH-DSA-SHA2-256s. ML-DSA-65, ML-KEM-768
(category 3) and SLH-DSA-SHA2-128s/192s stay supported and tested.

ML-DSA and ML-KEM come from the ``cryptography`` library (OpenSSL backend); SLH-DSA from
the ``slh-dsa`` package (0.2.5, LGPL-3.0, one maintainer; added at Keshav's request on
20 Dec 2026). None of it is code written here, and all of it is checked against NIST's ACVP vectors in tests/test_pqcore.py
(tests/fixtures/acvp/, see scripts/fetch_acvp.py).

Not claimed: side-channel resistance beyond what OpenSSL provides; a hybrid with a
classical KEM (a design choice for later, see AUTOPILOT); key storage or rotation.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

import slhdsa
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from slhdsa.lowlevel.addresses import Address
from slhdsa.lowlevel.xmss import XMSS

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
# name -> (slh-dsa parameter set, n, public key bytes, signature bytes); FIPS 205 Table 2
SLH = {
    "slh-dsa-sha2-128s": (slhdsa.sha2_128s, 16, 32, 7856),
    "slh-dsa-sha2-192s": (slhdsa.sha2_192s, 24, 48, 16224),
    "slh-dsa-sha2-256s": (slhdsa.sha2_256s, 32, 64, 29792),
}
DEFAULT_DSA, DEFAULT_KEM, DEFAULT_SLH = "ml-dsa-87", "ml-kem-1024", "slh-dsa-sha2-256s"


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


def slh_public_from_seeds(alg: str, sk_seed: bytes, pk_seed: bytes) -> bytes:
    """FIPS 205 Alg. 18 (slh_keygen_internal): PK = PK.seed || PK.root."""
    par = SLH[alg][0]
    root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
    return pk_seed + root


class SLHDSASigner:
    """Implements receipts.Signer with SLH-DSA, pure interface, empty context (FIPS 205 Alg. 22).

    ``seeds`` = (SK.seed, SK.prf, PK.seed), each n bytes, gives a deterministic key pair.
    Signing is hedged (fresh randomness) unless ``deterministic`` is set.
    """

    def __init__(self, alg: str = DEFAULT_SLH, seeds: tuple[bytes, bytes, bytes] | None = None,
                 deterministic: bool = False) -> None:
        if alg not in SLH:
            raise PQError(f"unknown SLH-DSA parameter set {alg!r}")
        par, n = SLH[alg][0], SLH[alg][1]
        sk_seed, sk_prf, pk_seed = seeds if seeds is not None else (os.urandom(n), os.urandom(n), os.urandom(n))
        if any(len(s) != n for s in (sk_seed, sk_prf, pk_seed)):
            raise PQError(f"{alg} seeds must be {n} bytes each")
        self.alg, self._randomize = alg, not deterministic
        self._pk = slh_public_from_seeds(alg, sk_seed, pk_seed)
        self._sk = slhdsa.SecretKey((sk_seed, sk_prf, pk_seed, self._pk[n:]), par)

    def public_key(self) -> bytes:
        return self._pk

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign_pure(message, randomize=self._randomize)


def _slh_verifier(alg: str):
    par, _, pk_len, sig_len = SLH[alg]

    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != pk_len or len(signature) != sig_len:
            return False
        try:
            return bool(slhdsa.PublicKey.from_digest(public_key, par).verify_pure(message, signature))
        except Exception:  # noqa: BLE001 - the library raises its own types on malformed input
            return False
    return verify


DSA_VERIFIERS = {alg: _dsa_verifier(alg) for alg in DSA} | {alg: _slh_verifier(alg) for alg in SLH}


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
