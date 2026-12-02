import hashlib
import itertools

import pytest

from leaktrace.merkle import MerkleLog, ProofError, verify_consistency, verify_inclusion

MAX = 40  # exhaustive over every (index, size) and (first, second) pair up to this size


def build(n):
    log = MerkleLog()
    for i in range(n):
        log.append(f"receipt-{i}".encode())
    return log


def flip(b: bytes) -> bytes:
    return bytes([b[0] ^ 1]) + b[1:]


def test_empty_root_is_hash_of_empty_string():
    assert MerkleLog().root() == hashlib.sha256(b"").digest()


def test_single_leaf_root_is_leaf_hash():
    log = build(1)
    assert log.root() == hashlib.sha256(b"\x00receipt-0").digest()


def test_two_leaf_root_matches_rfc_formula():
    log = build(2)
    l0 = hashlib.sha256(b"\x00receipt-0").digest()
    l1 = hashlib.sha256(b"\x00receipt-1").digest()
    assert log.root() == hashlib.sha256(b"\x01" + l0 + l1).digest()


def test_every_inclusion_proof_verifies():
    log = build(MAX)
    for n in range(1, MAX + 1):
        root = log.root(n)
        for i in range(n):
            proof = log.inclusion_proof(i, n)
            assert verify_inclusion(log.leaf_hash(f"receipt-{i}".encode()), i, n, proof, root), (i, n)


def test_every_consistency_proof_verifies():
    log = build(MAX)
    roots = [None] + [log.root(n) for n in range(1, MAX + 1)]
    for m, n in itertools.combinations_with_replacement(range(1, MAX + 1), 2):
        proof = log.consistency_proof(m, n)
        assert verify_consistency(m, n, roots[m], roots[n], proof), (m, n)


@pytest.mark.parametrize("n", [2, 3, 7, 8, 13, 32, 33])
def test_tampered_inclusion_proofs_fail(n):
    log = build(n)
    root = log.root()
    for i in range(n):
        leaf = log.leaf_hash(f"receipt-{i}".encode())
        proof = log.inclusion_proof(i)
        assert not verify_inclusion(flip(leaf), i, n, proof, root)
        assert not verify_inclusion(leaf, i, n, proof, flip(root))
        assert not verify_inclusion(leaf, (i + 1) % n, n, proof, root)
        if proof:
            assert not verify_inclusion(leaf, i, n, [flip(proof[0])] + proof[1:], root)
            assert not verify_inclusion(leaf, i, n, proof[:-1], root)
            assert not verify_inclusion(leaf, i, n, proof + [proof[-1]], root)


@pytest.mark.parametrize("m,n", [(1, 2), (3, 7), (4, 8), (5, 13), (8, 33), (31, 32)])
def test_tampered_consistency_proofs_fail(m, n):
    log = build(n)
    r1, r2 = log.root(m), log.root(n)
    proof = log.consistency_proof(m, n)
    assert not verify_consistency(m, n, flip(r1), r2, proof)
    assert not verify_consistency(m, n, r1, flip(r2), proof)
    assert not verify_consistency(m, n, r1, r2, [flip(proof[0])] + proof[1:])
    assert not verify_consistency(m, n, r1, r2, proof[:-1])


def test_rewriting_history_breaks_consistency():
    honest, forked = build(10), MerkleLog()
    for i in range(10):
        forked.append(b"tampered" if i == 4 else f"receipt-{i}".encode())
    proof = forked.consistency_proof(6, 10)
    assert not verify_consistency(6, 10, honest.root(6), forked.root(10), proof)


@pytest.mark.parametrize("args", [(0, 0), (5, 5), (-1, 3), (2, 99)])
def test_impossible_inclusion_requests_raise(args):
    with pytest.raises(ProofError):
        build(5).inclusion_proof(*args)


@pytest.mark.parametrize("args", [(0, 3), (4, 3), (2, 99)])
def test_impossible_consistency_requests_raise(args):
    with pytest.raises(ProofError):
        build(5).consistency_proof(*args)


def test_verifiers_reject_out_of_range_sizes():
    assert not verify_inclusion(b"x" * 32, 3, 3, [], b"y" * 32)
    assert not verify_consistency(0, 3, b"", b"", [])
    assert not verify_consistency(4, 3, b"", b"", [])
    assert not verify_consistency(2, 3, b"a" * 32, b"b" * 32, [])
