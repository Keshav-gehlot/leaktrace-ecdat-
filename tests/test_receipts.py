import hashlib
import dataclasses

import pytest

from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner
from leaktrace.receipts import (
    VERIFIERS,
    Receipt,
    ReceiptError,
    issue,
    KEY_ID_LEN,
    key_id,
    verify_logged,
    verify_signature,
)

T0 = 1_765_000_000


@pytest.fixture
def setup():
    log, signer = MerkleLog(), MLDSASigner()
    for i in range(3):  # receipts are not always entry 0
        log.append(b"other entry %d" % i)
    r = issue(log, signer, b"doc-42", b"session-7", T0)
    return log, signer, r


def test_issue_signs_logs_and_verifies(setup):
    log, signer, r = setup
    assert r.log_index == 3 and log.size == 4
    assert verify_signature(r, signer.public_key())
    assert verify_logged(r, signer.public_key(), log.size, log.inclusion_proof(3), log.root())


@pytest.mark.parametrize("field,value", [
    ("document_id", b"doc-43"), ("session_id", b"session-8"), ("issued_at", T0 + 1),
    ("log_index", 2), ("signature", b"\x00" * 3309),
])
def test_any_changed_field_fails(setup, field, value):
    _, signer, r = setup
    assert not verify_signature(dataclasses.replace(r, **{field: value}), signer.public_key())


def test_wrong_key_fails(setup):
    _, _, r = setup
    other = MLDSASigner()
    assert not verify_signature(r, other.public_key())
    # Even if the attacker also rewrites the key ID, the signature is still not theirs.
    assert not verify_signature(dataclasses.replace(r, key_id=key_id("ml-dsa-65", other.public_key())), other.public_key())


def test_unknown_algorithm_fails(setup):
    _, signer, r = setup
    assert "none" not in VERIFIERS
    assert not verify_signature(dataclasses.replace(r, alg="none"), signer.public_key())


def test_encoding_has_unambiguous_field_boundaries():
    base = dict(issued_at=T0, log_index=0, alg="ml-dsa-65", key_id=b"k" * KEY_ID_LEN, signature=b"")
    a = Receipt(document_id=b"ab", session_id=b"c", **base)
    b = Receipt(document_id=b"a", session_id=b"bc", **base)
    assert a.body() != b.body()


def test_inclusion_must_match_index_and_content(setup):
    log, signer, r = setup
    pk = signer.public_key()
    # proof for a different entry, or the right proof against a different claimed index
    assert not verify_logged(r, pk, log.size, log.inclusion_proof(2), log.root())
    # a validly signed receipt that was never logged
    unlogged = issue(MerkleLog(), signer, b"doc-42", b"session-7", T0)
    assert verify_signature(unlogged, pk)
    assert not verify_logged(unlogged, pk, log.size, log.inclusion_proof(0), log.root())


def test_receipt_still_verifies_after_log_grows(setup):
    log, signer, r = setup
    for i in range(10):
        log.append(b"later %d" % i)
    assert verify_logged(r, signer.public_key(), log.size, log.inclusion_proof(r.log_index), log.root())


@pytest.mark.parametrize("kw", [dict(issued_at=-1), dict(document_id=b"x" * 2000), dict(document_id="str")])
def test_bad_input_is_refused(kw):
    args = dict(document_id=b"d", session_id=b"s", issued_at=T0)
    args.update(kw)
    with pytest.raises(ReceiptError):
        issue(MerkleLog(), MLDSASigner(), **args)


def test_signature_by_right_key_but_wrong_key_id_fails():
    signer = MLDSASigner()
    r = Receipt(b"d", b"s", T0, 0, "ml-dsa-65", b"\x11" * KEY_ID_LEN, b"")
    r = dataclasses.replace(r, signature=signer.sign(r.body()))  # valid signature over a body naming another key
    assert not verify_signature(r, signer.public_key())


def test_logged_receipt_with_bad_signature_fails():
    log, signer = MerkleLog(), MLDSASigner()
    forged = Receipt(b"d", b"s", T0, 0, "ml-dsa-65", key_id("ml-dsa-65", signer.public_key()), b"\x00" * 3309)
    log.append(forged.entry())  # an attacker with log write access, but no signing key
    assert not verify_logged(forged, signer.public_key(), log.size, log.inclusion_proof(0), log.root())


def test_key_id_is_sha384_of_algorithm_and_key():
    signer = MLDSASigner()
    kid = key_id(signer.alg, signer.public_key())
    assert len(kid) == KEY_ID_LEN == 48
    assert kid == hashlib.sha384(signer.alg.encode() + b"\x00" + signer.public_key()).digest()
    assert key_id("ml-dsa-65", signer.public_key()) != key_id("ml-dsa-87", signer.public_key())


def test_receipt_naming_its_key_by_the_old_sha256_id_is_refused():
    signer = MLDSASigner()
    legacy = hashlib.sha256(signer.alg.encode() + b"\x00" + signer.public_key()).digest()
    r = Receipt(b"d", b"s", T0, 0, signer.alg, legacy, b"")
    r = dataclasses.replace(r, signature=signer.sign(r.body()))  # right key, valid signature, old-style ID
    assert not verify_signature(r, signer.public_key())
