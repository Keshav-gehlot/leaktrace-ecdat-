import hashlib
import itertools

import pytest

from leaktrace.merkle import (DEFAULT_HASHER, MerkleLog, ProofError, sha256, sha384, verify_consistency,
                              verify_inclusion)

MAX = 40  # exhaustive over every (index, size) and (first, second) pair up to this size


def build(n):
    log = MerkleLog()
    for i in range(n):
        log.append(f"receipt-{i}".encode())
    return log


def flip(b: bytes) -> bytes:
    return bytes([b[0] ^ 1]) + b[1:]


HASHES = [pytest.param(sha256, hashlib.sha256, id="sha256-rfc9162"), pytest.param(sha384, hashlib.sha384, id="sha384")]


@pytest.mark.parametrize("h,ref", HASHES)
def test_empty_root_is_hash_of_empty_string(h, ref):
    assert MerkleLog(h).root() == ref(b"").digest()


@pytest.mark.parametrize("h,ref", HASHES)
def test_single_leaf_root_is_leaf_hash(h, ref):
    log = MerkleLog(h)
    log.append(b"receipt-0")
    assert log.root() == ref(b"\x00receipt-0").digest()


@pytest.mark.parametrize("h,ref", HASHES)
def test_two_leaf_root_matches_rfc_formula(h, ref):
    log = MerkleLog(h)
    log.append(b"receipt-0")
    log.append(b"receipt-1")
    l0 = ref(b"\x00receipt-0").digest()
    l1 = ref(b"\x00receipt-1").digest()
    assert log.root() == ref(b"\x01" + l0 + l1).digest()


def test_default_hash_is_sha384():
    """NOVELTY.md W1 / paper "Quantum margin": binding commitments use a 384-bit hash."""
    assert DEFAULT_HASHER is sha384
    log = build(5)
    assert len(log.root()) == 48 and len(log.inclusion_proof(2)[0]) == 48


def test_proofs_do_not_verify_under_the_other_hash():
    log, other = build(7), MerkleLog(sha256)
    for i in range(7):
        other.append(f"receipt-{i}".encode())
    leaf = sha384(b"\x00receipt-2")
    assert verify_inclusion(leaf, 2, 7, log.inclusion_proof(2), log.root())
    assert not verify_inclusion(leaf, 2, 7, log.inclusion_proof(2), log.root(), sha256)
    assert not verify_inclusion(sha256(b"\x00receipt-2"), 2, 7, other.inclusion_proof(2), other.root())
    assert not verify_consistency(3, 7, log.root(3), log.root(), log.consistency_proof(3), sha256)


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


def test_kept_nodes_give_what_the_definitions_give_from_the_leaves_alone():
    """RFC 9162 2.1.1, worked out from the leaves every time, against the log that keeps its inner nodes."""
    def mth(leaves):
        if len(leaves) < 2:
            return leaves[0] if leaves else sha384(b"")
        k = 1 << (len(leaves) - 1).bit_length() - 1
        return sha384(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))
    log, leaves = MerkleLog(), []
    for i in range(70):
        assert [log.root(n) for n in range(i + 1)] == [mth(leaves[:n]) for n in range(i + 1)]
        log.append(b"%d" % i)
        leaves.append(sha384(b"\x00%d" % i))


def test_forgetting_the_newest_entries_leaves_the_log_as_it_was():
    for size in range(20):
        log, short = MerkleLog(), MerkleLog()
        for i in range(size):
            short.append(b"%d" % i)
        for i in range(20):
            log.append(b"%d" % i)
        log.forget_from(size)
        assert log.size == size and log.root() == short.root()
        for x in (log, short):                      # and it goes on from there in the same way
            for i in range(9):
                x.append(b"new %d" % i)
        assert log.root() == short.root() and [log.inclusion_proof(i) for i in range(log.size)] == [short.inclusion_proof(i) for i in range(log.size)]


def test_a_copy_of_the_log_stays_as_it_was_when_the_log_goes_on():
    log = MerkleLog()
    for i in range(40):
        copy, root = log.copy(), log.root()
        log.append(b"%d" % i)
        assert copy.size == i and copy.root() == root and list(copy.leaves) == list(log.leaves[:i])
        assert [copy.root(n) for n in range(i + 1)] == [log.root(n) for n in range(i + 1)]
        copy.append(b"only in the copy")
        assert log.leaves[i] == log.leaf_hash(b"%d" % i) and log.size == i + 1
