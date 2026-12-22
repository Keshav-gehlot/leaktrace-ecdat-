import dataclasses
import hashlib

import pytest

from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner
from leaktrace.receipts import key_id
from leaktrace.witness import (
    SignedTreeHead,
    EquivocationError,
    Witness,
    WitnessError,
    quorum_ok,
    sign_tree_head,
    verify_tree_head,
    verify_witnessed,
)

T0 = 1_765_000_000


def grow(log, n, tag=b"e"):
    for i in range(n):
        log.append(tag + b"%d" % log.size)


@pytest.fixture
def net():
    log, op = MerkleLog(), MLDSASigner()
    signers = [MLDSASigner() for _ in range(3)]
    witnesses = [Witness(s, op.public_key()) for s in signers]
    keys = {key_id(s.alg, s.public_key()): (s.alg, s.public_key()) for s in signers}
    return log, op, witnesses, keys


def cosign_all(witnesses, sth, proof=()):
    return [w.cosign(sth, proof) for w in witnesses]


def test_honest_growth_is_cosigned_and_meets_quorum(net):
    log, op, ws, keys = net
    grow(log, 5)
    sth1 = sign_tree_head(log, op, T0)
    cos = cosign_all(ws, sth1)          # first head: nothing to be consistent with
    assert verify_witnessed(sth1, op.public_key(), cos, keys, k=3)
    grow(log, 6)
    sth2 = sign_tree_head(log, op, T0 + 60)
    cos2 = cosign_all(ws, sth2, log.consistency_proof(5, 11))
    assert verify_witnessed(sth2, op.public_key(), cos2, keys, k=2)
    assert all(w.latest == sth2 for w in ws)


def test_fork_is_refused(net):
    log, op, ws, _ = net
    grow(log, 4)
    ws[0].cosign(sign_tree_head(log, op, T0))
    fork = MerkleLog(); grow(fork, 4, b"x"); grow(fork, 3)      # same size, other history
    sth = sign_tree_head(fork, op, T0 + 1)
    with pytest.raises(WitnessError, match="consistency"):
        ws[0].cosign(sth, fork.consistency_proof(4, 7))
    assert ws[0].latest.tree_size == 4


def test_rollback_is_refused(net):
    log, op, ws, _ = net
    grow(log, 3); small = sign_tree_head(log, op, T0)
    grow(log, 2); big = sign_tree_head(log, op, T0 + 1)
    ws[0].cosign(small); ws[0].cosign(big, log.consistency_proof(3, 5))
    with pytest.raises(WitnessError, match="rollback"):
        ws[0].cosign(small)


def test_equivocation_is_kept_as_evidence(net):
    log, op, ws, _ = net
    grow(log, 4); a = sign_tree_head(log, op, T0)
    other = MerkleLog(); grow(other, 4, b"y"); b = sign_tree_head(other, op, T0)
    ws[1].cosign(a)
    with pytest.raises(EquivocationError) as e:
        ws[1].cosign(b)
    assert (e.value.seen, e.value.conflicting) == (a, b) and ws[1].evidence == [(a, b)]
    assert verify_tree_head(a, op.public_key()) and verify_tree_head(b, op.public_key())
    assert ws[1].cosign(a)              # the same head again is fine


def test_bad_operator_signature_is_refused(net):
    log, op, ws, _ = net
    grow(log, 2)
    sth = dataclasses.replace(sign_tree_head(log, op, T0), timestamp=T0 + 1)
    with pytest.raises(WitnessError, match="operator signature"):
        ws[0].cosign(sth)
    stranger = Witness(MLDSASigner(), MLDSASigner().public_key())
    with pytest.raises(WitnessError):
        stranger.cosign(sign_tree_head(log, op, T0))


def test_quorum_counts_distinct_known_valid_witnesses(net):
    log, op, ws, keys = net
    grow(log, 3); sth = sign_tree_head(log, op, T0)
    c0, c1, _ = cosign_all(ws, sth)
    pk = op.public_key()
    assert not verify_witnessed(sth, pk, [c0, c0, c0], keys, k=2)          # one witness repeated
    rogue = Witness(MLDSASigner(), pk).cosign(sth)
    assert not verify_witnessed(sth, pk, [c0, rogue], keys, k=2)            # unknown key
    forged = dataclasses.replace(c1, signature=bytes(3309))
    assert not verify_witnessed(sth, pk, [c0, forged], keys, k=2)          # bad signature
    assert verify_witnessed(sth, pk, [c0, c1], keys, k=2)
    grow(log, 1); later = sign_tree_head(log, op, T0 + 1)
    assert not verify_witnessed(later, pk, [c0, c1], keys, k=2)           # cosigned another head
    assert not verify_witnessed(sth, pk, [c0, c1], keys, k=4)             # k > n
    assert not verify_witnessed(sth, MLDSASigner().public_key(), [c0, c1], keys, k=2)


@pytest.mark.parametrize("n,k,f,ok", [
    (3, 2, 0, True), (3, 2, 1, False), (4, 3, 1, True), (5, 4, 2, True), (5, 3, 1, False),
    (3, 4, 0, False), (3, 0, 0, False), (3, 2, -1, False),
])
def test_quorum_rule(n, k, f, ok):
    assert quorum_ok(n, k, f) is ok


def test_tree_head_and_cosignature_with_old_sha256_key_ids_are_refused(net):
    log, op, ws, keys = net
    grow(log, 3)
    legacy = lambda s: hashlib.sha256(s.alg.encode() + b"\x00" + s.public_key()).digest()
    sth = SignedTreeHead(log.size, log.root(), T0, op.alg, legacy(op), b"")
    sth = dataclasses.replace(sth, signature=op.sign(sth.body()))   # valid signature, old-style ID
    assert not verify_tree_head(sth, op.public_key())
    good = sign_tree_head(log, op, T0)
    c = ws[0].cosign(good)
    old = dataclasses.replace(c, key_id=legacy(ws[0].signer))
    assert verify_witnessed(good, op.public_key(), [c], keys, k=1)
    assert not verify_witnessed(good, op.public_key(), [old], {old.key_id: keys[c.key_id]}, k=1)
