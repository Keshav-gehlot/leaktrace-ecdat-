"""Append-only Merkle log with inclusion and consistency proofs.

Hashing and proof algorithms follow RFC 9162 (Certificate Transparency v2), section 2.1:
leaf hash = H(0x00 || data), interior node = H(0x01 || left || right). RFC 9162 uses
SHA-256; LeakTrace defaults to SHA-384 (NOVELTY.md W1, paper "Quantum margin": the log is
where codewords and receipts are *bound*, so its collision resistance carries the
non-frameability argument, and generic quantum collision search is O(2^(n/3)) queries,
about 2^128 for n = 384 but only about 2^85 for n = 256). `sha256` stays available for
RFC 9162 interoperability and its test vectors.
Proof *generation* follows the recursive definitions (MTH, PATH, PROOF/SUBPROOF), over inner nodes
that are kept once they are complete, so a root or a proof costs a few dozen hashes, not the whole log;
proof *verification* follows the iterative algorithms in 2.1.3.2 and 2.1.4.2, so the
two sides are implemented independently and tests check that they agree.

The hash function is a parameter so a post-quantum-era migration (e.g. SHA3-256) only
changes the hasher, not the log logic.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Mapping, Sequence

Hasher = Callable[[bytes], bytes]


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


DEFAULT_HASHER: Hasher = sha384


class ProofError(ValueError):
    """Raised when a proof is requested for impossible parameters."""


def _largest_pow2_below(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


class MerkleLog:
    """In-memory append-only log. Entries are opaque bytes; only their hashes are kept."""

    def __init__(self, hasher: Hasher = DEFAULT_HASHER) -> None:
        self._h = hasher
        # _full[h][i]: the root over the 2**h leaves from leaf i * 2**h on; _full[0] are the leaf hashes themselves
        self._full: list[list[bytes]] = [[]]

    # --- hashing -------------------------------------------------------------
    def leaf_hash(self, entry: bytes) -> bytes:
        return self._h(b"\x00" + entry)

    def _node(self, left: bytes, right: bytes) -> bytes:
        return self._h(b"\x01" + left + right)

    def _mth(self, start: int, n: int) -> bytes:
        """MTH over the n leaves from ``start`` on. The definitions only ever ask for ranges that begin at a multiple of
        the power of two they are split at, so a range of 2**h leaves is a node that is already there."""
        if n == 0:
            return self._h(b"")
        if n & (n - 1) == 0:
            return self._full[n.bit_length() - 1][start // n]
        k = _largest_pow2_below(n)
        return self._node(self._mth(start, k), self._mth(start + k, n - k))

    # --- log operations ------------------------------------------------------
    def append(self, entry: bytes) -> int:
        """Append an entry; returns its index. Entries can never be changed or removed."""
        return self.append_leaf(self.leaf_hash(entry))

    def append_leaf(self, leaf: bytes) -> int:
        """Rebuild a log from storage where an entry's bytes were erased and only its leaf hash was kept."""
        level = 0
        self._full[0].append(leaf)
        while len(self._full[level]) % 2 == 0:
            if level + 1 == len(self._full):
                self._full.append([])
            self._full[level + 1].append(self._node(*self._full[level][-2:]))
            level += 1
        return self.size - 1

    def copy(self) -> "MerkleLog":
        """This log as it is now: entries added later do not change it."""
        out = MerkleLog(self._h)
        out._full = [list(nodes) for nodes in self._full]
        return out

    def forget_from(self, size: int) -> None:
        """Back to the first ``size`` entries, for entries whose storing failed: they were never part of a signed head."""
        for level, nodes in enumerate(self._full):
            del nodes[size >> level:]

    @property
    def leaves(self) -> Sequence[bytes]:
        return self._full[0]

    @property
    def size(self) -> int:
        return len(self._full[0])

    def root(self, tree_size: int | None = None) -> bytes:
        n = self.size if tree_size is None else tree_size
        if not 0 <= n <= self.size:
            raise ProofError(f"tree_size {n} outside 0..{self.size}")
        return self._mth(0, n)

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> list[bytes]:
        n = self.size if tree_size is None else tree_size
        if not 0 < n <= self.size or not 0 <= index < n:
            raise ProofError(f"no inclusion proof for index {index} in tree of size {n}")
        return self._path(index, 0, n)

    def _path(self, m: int, start: int, n: int) -> list[bytes]:
        if n == 1:
            return []
        k = _largest_pow2_below(n)
        if m < k:
            return self._path(m, start, k) + [self._mth(start + k, n - k)]
        return self._path(m - k, start + k, n - k) + [self._mth(start, k)]

    def multiproof(self, indices: Collection[int]) -> list[bytes]:
        """The hashes that give the root together with the leaves at ``indices``: one proof for many leaves."""
        if not indices or not all(0 <= i < self.size for i in indices):
            raise ProofError("no such leaves")
        out: list[bytes] = []

        def walk(start: int, n: int, want: list[int]) -> None:
            if not want:
                out.append(self._mth(start, n))
            elif n > 1:
                k = _largest_pow2_below(n)
                walk(start, k, [i for i in want if i < start + k])
                walk(start + k, n - k, [i for i in want if i >= start + k])
        walk(0, self.size, sorted(set(indices)))
        return out

    def consistency_proof(self, first: int, second: int | None = None) -> list[bytes]:
        n = self.size if second is None else second
        if not 0 < first <= n <= self.size:
            raise ProofError(f"no consistency proof from size {first} to {n}")
        return self._subproof(first, 0, n, True)

    def _subproof(self, m: int, start: int, n: int, complete: bool) -> list[bytes]:
        if m == n:
            return [] if complete else [self._mth(start, n)]
        k = _largest_pow2_below(n)
        if m <= k:
            return self._subproof(m, start, k, complete) + [self._mth(start + k, n - k)]
        return self._subproof(m - k, start + k, n - k, False) + [self._mth(start, k)]


# --- verification (RFC 9162 2.1.3.2 and 2.1.4.2), independent of MerkleLog ---------

def verify_inclusion(leaf_hash: bytes, index: int, tree_size: int, proof: Sequence[bytes],
                     root: bytes, hasher: Hasher = DEFAULT_HASHER) -> bool:
    if not 0 <= index < tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = hasher(b"\x01" + p + r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hasher(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_multiproof(leaves: Mapping[int, bytes], tree_size: int, proof: Sequence[bytes], root: bytes, hasher: Hasher = DEFAULT_HASHER) -> bool:
    """``leaves``: index -> leaf hash. True if they all stand at their places in the tree with this root."""
    if not leaves or not 0 < tree_size < 1 << 48 or not all(0 <= i < tree_size for i in leaves):
        return False
    rest = iter(proof)

    def walk(start: int, n: int, want: list[int]) -> bytes:
        if not want:
            return next(rest)
        if n == 1:
            return leaves[start]
        k = _largest_pow2_below(n)
        left = walk(start, k, [i for i in want if i < start + k])
        return hasher(b"\x01" + left + walk(start + k, n - k, [i for i in want if i >= start + k]))
    try:
        return walk(0, tree_size, sorted(leaves)) == root and next(rest, None) is None
    except StopIteration:
        return False


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes,
                       proof: Sequence[bytes], hasher: Hasher = DEFAULT_HASHER) -> bool:
    if not 0 < first <= second:
        return False
    if first == second:
        return len(proof) == 0 and first_root == second_root
    path = list(proof)
    if not path:
        return False
    if first & (first - 1) == 0:  # first is an exact power of two
        path = [first_root] + path
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = hasher(b"\x01" + c + fr)
            sr = hasher(b"\x01" + c + sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = hasher(b"\x01" + sr + c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0
