"""pqcore against NIST ACVP vectors (FIPS 203/204) and RFC 5869, plus the key wrap.

Vectors: tests/fixtures/acvp/pq_vectors.json, extracted by scripts/fetch_acvp.py from
usnistgov/ACVP-Server (source URLs and SHA-256 of each file are recorded in it).
"""

import dataclasses
import hashlib
import hmac
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from leaktrace import pqcore
from leaktrace.gate import KeyReleaseGate, ReleaseRequest
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import (
    DSA,
    DSA_VERIFIERS,
    KEM,
    MLDSASigner,
    PQError,
    Recipient,
    wrap,
)
from leaktrace.receipts import issue, key_id, verify_logged
from leaktrace.witness import Witness, sign_tree_head

V = json.loads((Path(__file__).parent / "fixtures" / "acvp" / "pq_vectors.json").read_text())["cases"]
H = bytes.fromhex


@pytest.mark.parametrize("alg,tag", [("ml-kem-768", "mlkem768"), ("ml-kem-1024", "mlkem1024")])
def test_mlkem_keygen_matches_nist(alg, tag):
    cases = V[f"{tag}_keygen"]
    assert len(cases) == 25
    for t in cases:
        assert Recipient(alg, H(t["d"] + t["z"])).public_key() == H(t["ek"]), t["tcId"]


@pytest.mark.parametrize("alg,tag", [("ml-dsa-65", "mldsa65"), ("ml-dsa-87", "mldsa87")])
def test_mldsa_keygen_matches_nist(alg, tag):
    cases = V[f"{tag}_keygen"]
    assert len(cases) == 25
    for t in cases:
        assert MLDSASigner(alg, H(t["seed"])).public_key() == H(t["pk"]), t["tcId"]


@pytest.mark.parametrize("alg,tag", [("ml-dsa-65", "mldsa65"), ("ml-dsa-87", "mldsa87")])
def test_mldsa_sigver_matches_nist(alg, tag):
    """External/pure interface with a context string: valid ones verify, modified ones don't."""
    _, pk_cls, _, _ = DSA[alg]
    cases = V[f"{tag}_sigver"]
    assert {t["testPassed"] for t in cases} == {True, False}   # both kinds are exercised
    for t in cases:
        pk = pk_cls.from_public_bytes(H(t["pk"]))
        try:
            pk.verify(H(t["signature"]), H(t["message"]), H(t["context"]) or None)
            accepted = True
        except InvalidSignature:
            accepted = False
        assert accepted == t["testPassed"], (t["tcId"], t["reason"])


@pytest.mark.parametrize("alg,tag", [("ml-kem-768", "mlkem768"), ("ml-kem-1024", "mlkem1024")])
def test_wrap_applies_the_fips203_encapsulation_key_check(alg, tag):
    cases = V[f"{tag}_ek_check"]
    assert {t["testPassed"] for t in cases} == {True, False}
    for t in cases:
        if t["testPassed"]:
            assert wrap(H(t["ek"]), b"k" * 32, b"ctx", alg).alg == alg
        else:
            with pytest.raises(PQError):
                wrap(H(t["ek"]), b"k" * 32, b"ctx", alg)


def _hkdf_rfc5869(ikm, salt, info, length):
    """HKDF written from RFC 5869 §2 with the standard library, independent of `cryptography`."""
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm, block, i = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        okm, i = okm + block, i + 1
    return okm[:length]


def test_hkdf_sha256_matches_rfc5869_test_case_1():
    ikm, salt, info = b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA))
    expected = H("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    lib = HKDF(algorithm=hashes.SHA256(), length=42, salt=salt, info=info).derive(ikm)
    assert lib == expected
    assert _hkdf_rfc5869(ikm, salt, info, 42) == expected


@pytest.mark.parametrize("alg", sorted(DSA))
def test_sizes_match_fips204(alg):
    s = MLDSASigner(alg)
    sig = s.sign(b"m")
    assert (len(s.public_key()), len(sig)) == DSA[alg][2:]
    assert DSA_VERIFIERS[alg](s.public_key(), b"m", sig)
    assert not DSA_VERIFIERS[alg](s.public_key(), b"m2", sig)
    assert not DSA_VERIFIERS[alg](s.public_key()[:-1], b"m", sig)     # wrong length rejected


@pytest.mark.parametrize("alg", sorted(KEM))
def test_wrap_round_trip_and_tampering(alg):
    alice, eve = Recipient(alg), Recipient(alg)
    dkey = bytes(range(32))
    w = wrap(alice.public_key(), dkey, b"receipt-body", alg)
    assert len(w.kem_ciphertext) == KEM[alg][3]
    assert alice.unwrap(w, b"receipt-body") == dkey
    bad = [
        (eve, w, b"receipt-body"),                                                   # wrong recipient
        (alice, w, b"another-receipt"),                                              # replayed for another receipt
        (alice, dataclasses.replace(w, ciphertext=bytes([w.ciphertext[0] ^ 1]) + w.ciphertext[1:]), b"receipt-body"),
        (alice, dataclasses.replace(w, nonce=bytes(12)), b"receipt-body"),
        (alice, dataclasses.replace(w, kem_ciphertext=bytes([w.kem_ciphertext[0] ^ 1]) + w.kem_ciphertext[1:]), b"receipt-body"),
    ]
    for who, wk, aad in bad:
        with pytest.raises(PQError):
            who.unwrap(wk, aad)


def test_wrap_refuses_mismatched_parameter_sets():
    r768 = Recipient("ml-kem-768")
    with pytest.raises(PQError):
        wrap(r768.public_key(), b"k" * 32, b"", "ml-kem-1024")
    w = wrap(r768.public_key(), b"k" * 32, b"")
    with pytest.raises(PQError):
        Recipient("ml-kem-1024").unwrap(dataclasses.replace(w, alg="ml-kem-1024"), b"")
    with pytest.raises(PQError):                 # a 768 wrap relabelled as 1024 is refused, not opened
        r768.unwrap(dataclasses.replace(w, alg="ml-kem-1024"), b"")
    with pytest.raises(PQError):
        MLDSASigner("ml-dsa-44")
    with pytest.raises(PQError):
        wrap(r768.public_key(), b"k" * 32, b"", "ml-kem-512")


def test_key_encryption_key_is_bound_to_parameter_set_and_kem_ciphertext():
    """Defence in depth: ML-KEM's implicit rejection already changes the secret for a changed
    ciphertext, so the binding in HKDF's info is checked on the derivation itself."""
    ss = b"\x07" * 32
    base = pqcore._kek("ml-kem-768", ss, b"c" * 1088)
    assert base != pqcore._kek("ml-kem-768", ss, b"d" + b"c" * 1087)
    assert base != pqcore._kek("ml-kem-1024", ss, b"c" * 1088)


def test_mldsa_receipts_log_and_gate_release_a_wrapped_key():
    log, dist, op = MerkleLog(), MLDSASigner(), MLDSASigner("ml-dsa-87")
    ws = [MLDSASigner() for _ in range(3)]
    witnesses = [Witness(s, op.public_key()) for s in ws]
    keys = {key_id(s.alg, s.public_key()): (s.alg, s.public_key()) for s in ws}
    dkey = b"\x42" * 32
    gate = KeyReleaseGate(dist.public_key(), op.public_key(), keys, k=2, document_keys={b"doc": dkey})
    r = issue(log, dist, b"doc", b"alice/1", 1_767_225_600)
    sth = sign_tree_head(log, op, 1_767_225_660)
    req = ReleaseRequest(r, sth, [w.cosign(sth) for w in witnesses[:2]], log.inclusion_proof(0, 1))
    assert verify_logged(r, dist.public_key(), 1, req.inclusion_proof, sth.root)
    alice = Recipient()
    assert alice.unwrap(gate.release_wrapped(req, alice.public_key()), r.body()) == dkey


def test_no_classical_signature_left_in_leaktrace():
    """ECDAT's self-scan target: no quantum-vulnerable algorithm in LeakTrace's own code."""
    from ecdat.scan import scan
    found = {f.algorithm: f.rule.quantum for f in scan(Path(pqcore.__file__).parent)}
    assert "vulnerable" not in found.values(), found
    assert {"ML-DSA-65", "ML-KEM-768"} <= found.keys()
