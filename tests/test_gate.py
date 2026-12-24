import dataclasses

import pytest

from leaktrace.gate import REASONS, GateRefused, KeyReleaseGate, ReleaseRequest
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, issue, key_id
from leaktrace.witness import Witness, sign_tree_head

T0 = 1_765_000_000
DOC, KEY = b"doc-42", b"\x11" * 32


@pytest.fixture
def world():
    log, dist, op = MerkleLog(), MLDSASigner(), MLDSASigner()
    wsigners = [MLDSASigner() for _ in range(3)]
    witnesses = [Witness(s, op.public_key()) for s in wsigners]
    wkeys = {key_id(s.alg, s.public_key()): (s.alg, s.public_key()) for s in wsigners}
    for i in range(4):                       # other releases already in the log
        issue(log, dist, b"other-%d" % i, b"s", T0)
    receipt = issue(log, dist, DOC, b"session-7", T0 + 5)
    issue(log, dist, b"later", b"s", T0 + 6)
    sth = sign_tree_head(log, op, T0 + 10)
    cos = [w.cosign(sth) for w in witnesses]
    gate = KeyReleaseGate(dist.public_key(), op.public_key(), wkeys, k=2, document_keys={DOC: KEY})
    req = ReleaseRequest(receipt, sth, cos, log.inclusion_proof(receipt.log_index, sth.tree_size))
    return dict(log=log, dist=dist, op=op, witnesses=witnesses, gate=gate, req=req)


def refused(gate, req):
    with pytest.raises(GateRefused) as e:
        gate.release(req)
    return e.value.reason


def test_valid_evidence_releases_the_key(world):
    assert world["gate"].release(world["req"]) == KEY


def test_forged_receipt_signature_is_refused(world):
    req = world["req"]
    bad = dataclasses.replace(req.receipt, signature=bytes(3309))
    assert refused(world["gate"], dataclasses.replace(req, receipt=bad)) == REASONS[0]


def test_receipt_from_another_signer_is_refused(world):
    log, req = world["log"], world["req"]
    rogue = issue(log, MLDSASigner(), DOC, b"session-7", T0)
    assert refused(world["gate"], dataclasses.replace(req, receipt=rogue)) == REASONS[0]


def test_editing_the_document_id_breaks_the_signature(world):
    req = world["req"]
    bad = dataclasses.replace(req.receipt, document_id=b"doc-43")
    assert refused(world["gate"], dataclasses.replace(req, receipt=bad)) == REASONS[0]


def test_unknown_document_is_refused(world):
    gate = dataclasses.replace(world["gate"], document_keys={b"something-else": KEY})
    assert refused(gate, world["req"]) == REASONS[1]


def test_too_few_cosignatures_is_refused(world):
    req = world["req"]
    assert refused(world["gate"], dataclasses.replace(req, cosignatures=req.cosignatures[:1])) == REASONS[2]


def test_repeated_cosignature_counts_once(world):
    req = world["req"]
    one = req.cosignatures[0]
    assert refused(world["gate"], dataclasses.replace(req, cosignatures=[one, one, one])) == REASONS[2]


def test_tree_head_from_another_operator_is_refused(world):
    req = world["req"]
    forged = sign_tree_head(world["log"], MLDSASigner(), T0 + 10)
    assert refused(world["gate"], dataclasses.replace(req, sth=forged)) == REASONS[2]


def test_receipt_logged_after_the_witnessed_tree_is_refused(world):
    log, dist, op, ws, req = world["log"], world["dist"], world["op"], world["witnesses"], world["req"]
    old_sth = sign_tree_head(log, op, T0 + 10)            # tree of size 6
    old_cos = [w.cosign(old_sth) for w in ws]
    late = issue(log, dist, DOC, b"session-9", T0 + 20)   # index 6: not in that tree
    bad = ReleaseRequest(late, old_sth, old_cos, req.inclusion_proof)
    assert refused(world["gate"], bad) == REASONS[3]


def test_proof_for_another_entry_is_refused(world):
    req, log = world["req"], world["log"]
    other_proof = log.inclusion_proof(0, req.sth.tree_size)
    assert refused(world["gate"], dataclasses.replace(req, inclusion_proof=other_proof)) == REASONS[4]


def test_valid_but_unlogged_receipt_is_refused(world):
    # Correctly signed, claims index 2, but was never appended: entry 2 is a different receipt.
    req, dist = world["req"], world["dist"]
    from leaktrace.receipts import Receipt
    unsigned = Receipt(DOC, b"off-the-books", T0, 2, dist.alg, key_id(dist.alg, dist.public_key()), b"")
    ghost = dataclasses.replace(unsigned, signature=dist.sign(unsigned.body()))
    proof = world["log"].inclusion_proof(2, req.sth.tree_size)
    assert refused(world["gate"], ReleaseRequest(ghost, req.sth, req.cosignatures, proof)) == REASONS[4]


def test_truncated_proof_is_refused(world):
    req = world["req"]
    assert refused(world["gate"], dataclasses.replace(req, inclusion_proof=req.inclusion_proof[:-1])) == REASONS[4]


@pytest.fixture
def acked(world):
    """The same world, with a gate that knows who the recipients are and one acknowledged release."""
    w, alice, phone = world, MLDSASigner(), Recipient()
    enrolled = {key_id(alice.alg, alice.public_key()): (alice.alg, alice.public_key())}
    ack = acknowledge(alice, DOC, b"alice/1", T0 + 20, key_id(w["dist"].alg, w["dist"].public_key()),
                      phone.alg, phone.public_key())
    receipt = issue(w["log"], w["dist"], DOC, b"alice/1", T0 + 20, ack, alice.public_key())
    sth = sign_tree_head(w["log"], w["op"], T0 + 30)
    proof = w["log"].consistency_proof(w["req"].sth.tree_size, sth.tree_size)
    cos = [x.cosign(sth, proof) for x in w["witnesses"]]
    gate = dataclasses.replace(w["gate"], recipient_keys=enrolled)
    req = ReleaseRequest(receipt, sth, cos, w["log"].inclusion_proof(receipt.log_index, sth.tree_size))
    old = dataclasses.replace(req, receipt=w["req"].receipt,
                              inclusion_proof=w["log"].inclusion_proof(w["req"].receipt.log_index, sth.tree_size))
    return dict(gate=gate, req=req, phone=phone, unacknowledged=old)


def test_acknowledged_release_goes_to_the_acknowledged_key(acked):
    wrapped = acked["gate"].release_wrapped(acked["req"], acked["phone"].public_key())
    assert acked["phone"].unwrap(wrapped, acked["req"].receipt.body()) == KEY


def test_key_is_not_wrapped_to_a_key_the_recipient_did_not_name(acked):
    with pytest.raises(GateRefused) as e:
        acked["gate"].release_wrapped(acked["req"], Recipient().public_key())
    assert e.value.reason == REASONS[6]


def test_logged_release_nobody_acknowledged_is_refused(acked):
    """Everything about it is genuine except that no recipient took part."""
    assert refused(acked["gate"], acked["unacknowledged"]) == REASONS[5]
    blind = dataclasses.replace(acked["gate"], recipient_keys=None)
    assert blind.release(acked["unacknowledged"]) == KEY          # allowed for a gate that only guards the log
    with pytest.raises(GateRefused) as e:
        blind.release_wrapped(acked["req"], acked["phone"].public_key())
    assert e.value.reason == REASONS[5]                            # but it never wraps on trust
