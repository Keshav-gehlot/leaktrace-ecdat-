"""Inventory-driven evidence renewal (NOVELTY.md §7, part B).

Every evidence record keeps a chain of links. The first link ("origin") commits to the
record's content with a hash; each later link re-anchors the previous one before the
algorithms it depends on reach their deadline. A link records its dependencies as
(algorithm, role) pairs, the same algorithm names ECDAT writes into the CBOM, so the
inventory, not a calendar, decides which records need renewal and which kind:

The renewal signer is meant to be SLH-DSA (FIPS 205, hash-based; ``pqcore.SLHDSASigner``), so
renewed evidence rests on hash functions only; any signer with ``alg``, ``sign`` and
``public_key`` works.

* ``timestamp``: only a signature algorithm is expiring. The new link signs the hash of the
  previous link (RFC 4998 "timestamp renewal").
* ``rehash``: a hash algorithm is expiring. The new link also re-hashes the record content
  under a stronger hash (RFC 4998 "hash-tree renewal"); this needs the content.

One renewal run signs a single Merkle root over all records it renews (batching as in
RFC 4998 archive timestamps), so the signature cost per run is one signature.

The dependency list decides when a record expires, so nobody may shorten it. It is hashed
into the origin link (every later link commits to it), and because an unrenewed origin link
is not signed by anyone, ``verify_chain`` and ``plan_and_renew`` also take ``evidence_deps``,
the dependencies the caller recomputed from the record itself (``inventory.depends_on``),
and refuse a chain that lists anything else.

Deadline soundness (the checked property): for every record and every time t up to the
horizon, ``verify_chain(content, chain, t, ...)`` accepts. ``uncovered`` lists the
(record, t) pairs where it does not. What is not claimed: that the creation time of a link
is trustworthy beyond the signature on its batch (temporal anchoring, W3, is a separate
task), and that the deadlines in a policy are right (they come from the user).
"""
from __future__ import annotations

import dataclasses
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Sequence

from .merkle import MerkleLog, verify_inclusion

SIGN, HASH = "sign", "hash"
DOMAIN = b"LeakTrace-renewal-v2"   # v2: the origin's dependencies are inside the hashed leaf

HASHES: dict[str, Callable[[bytes], bytes]] = {
    "SHA-1": lambda b: hashlib.sha1(b).digest(),      # only so legacy evidence can be modelled
    "SHA-256": lambda b: hashlib.sha256(b).digest(),
    "SHA-384": lambda b: hashlib.sha384(b).digest(),
    "SHA3-256": lambda b: hashlib.sha3_256(b).digest(),
    "SHA3-384": lambda b: hashlib.sha3_384(b).digest(),
}


class RenewalError(ValueError):
    pass


def _lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _u64(n: int) -> bytes:
    return struct.pack(">q", n)


def _deps_bytes(deps: Iterable) -> bytes:
    items = sorted(deps)
    return _u64(len(items)) + b"".join(_lp(a.encode()) + _lp(role.encode()) for a, role in items)


@dataclass(frozen=True)
class Link:
    kind: str                                   # origin | timestamp | rehash
    created: int
    hash_alg: str
    sign_alg: str | None                        # None for an origin link without a signature
    digest: bytes                               # content hash under hash_alg (b"" for timestamp)
    prev: bytes                                 # hash_alg(previous link encoding), b"" for origin
    extra_deps: frozenset = frozenset()         # deps of the original evidence (origin only)
    root: bytes = b""
    index: int = 0
    size: int = 0
    proof: tuple = ()
    key: bytes = b""
    signature: bytes = b""

    @property
    def deps(self) -> frozenset:
        d = {(self.hash_alg, HASH)} | set(self.extra_deps)
        if self.sign_alg:
            d.add((self.sign_alg, SIGN))
        return frozenset(d)

    def leaf(self) -> bytes:
        return (DOMAIN + _lp(self.kind.encode()) + _u64(self.created) + _lp(self.hash_alg.encode())
                + _lp(self.digest) + _lp(self.prev) + _deps_bytes(self.extra_deps))

    def encode(self) -> bytes:
        return self.leaf() + _lp(self.root) + _u64(self.size) + _lp(self.key) + _lp(self.signature)


def origin(content: bytes, created: int, hash_alg: str, evidence_deps: Iterable = ()) -> Link:
    """First link: the evidence as issued, e.g. a receipt signed with ML-DSA-87 over SHA-256."""
    h = HASHES[hash_alg]
    return Link("origin", created, hash_alg, None, h(content), b"", frozenset(evidence_deps))


def trusted_until(link: Link, deadlines: Mapping[str, int]) -> int:
    try:
        return min(deadlines[a] for a, _ in link.deps)
    except KeyError as e:   # an algorithm the inventory has no deadline for is a policy bug
        raise RenewalError(f"no deadline for algorithm {e.args[0]!r}") from None


def _hash_until(link: Link, deadlines: Mapping[str, int]) -> int:
    return min(deadlines[a] for a, r in link.deps if r == HASH)


def _open_hash_deadline(chain: Sequence[Link], deadlines: Mapping[str, int]) -> int:
    """Earliest hash deadline of a link that no later rehash link has re-bound.

    Every link's hash counts, not just the newest one's: a timestamp renewal leaves the
    content bound only by the older hash, so that hash's deadline still matters.
    """
    due = 1 << 62
    for i, link in enumerate(chain):
        if not any(later.kind == "rehash" for later in chain[i + 1:]):
            due = min(due, _hash_until(link, deadlines))
    return due


def _batch_message(hash_alg: str, sign_alg: str, created: int, size: int, root: bytes) -> bytes:
    return DOMAIN + b"/batch" + _lp(hash_alg.encode()) + _lp(sign_alg.encode()) + _u64(created) + _u64(size) + _lp(root)


@dataclass
class PlanResult:
    renewed: dict = field(default_factory=dict)   # record id -> kind
    lapsed: list = field(default_factory=list)    # already past a deadline: cannot be repaired
    needs_content: list = field(default_factory=list)
    signatures: int = 0


DEPS_CHANGED = "origin link does not list the dependencies of this evidence"


def plan_and_renew(archive: dict, contents: Mapping, deadlines: Mapping[str, int], now: int,
                   margin: int, signer, hash_alg: str, *, evidence_deps: Mapping) -> PlanResult:
    """Renew every record whose newest link stops being trusted before ``now + margin``.

    ``archive`` maps record id -> list[Link] and is extended in place. ``contents`` maps
    record id -> content bytes for records whose content is still available.
    ``evidence_deps`` maps record id -> the dependencies recomputed from the record; a chain
    that lists others is an error, because it would otherwise be skipped and lapse unseen.
    """
    if HASHES.get(hash_alg) is None:
        raise RenewalError(f"unknown hash {hash_alg!r}")
    for alg in (hash_alg, signer.alg):
        if deadlines.get(alg, -1) <= now + margin:
            raise RenewalError(f"renewal algorithm {alg} is itself at risk before {now + margin}")
    res, todo = PlanResult(), []
    for rid, chain in archive.items():
        if chain[0].extra_deps != frozenset(evidence_deps[rid]):
            raise RenewalError(f"{rid}: {DEPS_CHANGED}")
        last = chain[-1]
        until = trusted_until(last, deadlines)
        hash_due = _open_hash_deadline(chain, deadlines)  # earliest hash not yet re-bound by a rehash
        if until > now + margin and hash_due > now + margin:
            continue
        if min(until, hash_due) <= now:
            res.lapsed.append(rid)
            continue
        rehash = hash_due <= now + margin
        if rehash and rid not in contents:
            res.needs_content.append(rid)
            continue
        todo.append((rid, "rehash" if rehash else "timestamp"))
    res.renewed = renew(archive, todo, contents, now, signer, hash_alg)
    res.signatures = 1 if todo else 0
    return res


def renew(archive: dict, todo: Sequence[tuple], contents: Mapping, now: int, signer,
          hash_alg: str) -> dict:
    """Append one renewal link of the given kind to each record in ``todo`` under one signed
    Merkle root. No policy check: ``plan_and_renew`` decides what to renew; baselines that
    renew on a fixed schedule call this directly."""
    h = HASHES[hash_alg]
    links = [(rid, Link(kind, now, hash_alg, signer.alg,
                        h(contents[rid]) if kind == "rehash" else b"", h(archive[rid][-1].encode())))
             for rid, kind in todo]
    if not links:
        return {}
    log = MerkleLog(h)
    for _, link in links:
        log.append(link.leaf())
    root, size = log.root(), log.size
    sig = signer.sign(_batch_message(hash_alg, signer.alg, now, size, root))
    for i, (rid, link) in enumerate(links):
        archive[rid].append(dataclasses.replace(link, root=root, index=i, size=size,
                                                proof=tuple(log.inclusion_proof(i)),
                                                key=signer.public_key(), signature=sig))
    return dict(todo)


def verify_chain(content: bytes | None, chain: Sequence[Link], t: int, deadlines: Mapping[str, int],
                 verifiers: Mapping[str, Callable[[bytes, bytes, bytes], bool]],
                 trusted_keys: Iterable[bytes], evidence_deps: Iterable) -> tuple[bool, str]:
    """Is the record's evidence still sound at time ``t``? Returns (ok, reason).

    ``evidence_deps`` comes from the record, never from the chain. The caller checks the
    original evidence itself (e.g. ``receipts.verify_logged``); this checks its renewals."""
    keys = set(trusted_keys)
    if not chain or chain[0].kind != "origin":
        return False, "chain does not start with an origin link"
    if chain[0].extra_deps != frozenset(evidence_deps):
        return False, DEPS_CHANGED
    if chain[0].hash_alg not in HASHES:
        return False, "link 0: unknown algorithm"
    if content is not None and HASHES[chain[0].hash_alg](content) != chain[0].digest:
        return False, "content does not match the origin digest"
    for i in range(1, len(chain)):
        prev, link = chain[i - 1], chain[i]
        h = HASHES.get(link.hash_alg)
        verify = verifiers.get(link.sign_alg or "")
        if h is None or verify is None or link.kind not in ("timestamp", "rehash"):
            return False, f"link {i}: unknown algorithm or kind"
        if link.key not in keys:
            return False, f"link {i}: renewal key not trusted"
        if link.prev != h(prev.encode()):
            return False, f"link {i}: does not bind the previous link"
        if not verify_inclusion(h(b"\x00" + link.leaf()), link.index, link.size, link.proof, link.root, h):
            return False, f"link {i}: not in its signed batch"
        if not verify(link.key, _batch_message(link.hash_alg, link.sign_alg, link.created, link.size, link.root),
                      link.signature):
            return False, f"link {i}: batch signature does not verify"
        if link.created >= trusted_until(prev, deadlines):
            return False, f"link {i}: made at {link.created}, after link {i - 1} expired"
        if link.created < prev.created:
            return False, f"link {i}: older than the link it renews"
        if link.kind == "rehash" and content is not None and h(content) != link.digest:
            return False, f"link {i}: rehash digest does not match the content"
    # a link whose hash expired by t no longer binds the content: a later rehash link,
    # made before that hash expired, must bind it again (RFC 4998 hash-tree renewal)
    for i, link in enumerate(chain):
        hu = _hash_until(link, deadlines)
        if hu <= t and not any(later.kind == "rehash" and later.created < hu for later in chain[i + 1:]):
            return False, f"hash of link {i} expired at {hu} with no rehash before it"
    # walk from the origin: each link must be trusted at t, or be renewed in time by the next
    for i, link in enumerate(chain):
        if trusted_until(link, deadlines) > t:
            return True, "ok"
        if i + 1 == len(chain):
            return False, f"link {i} expired at {trusted_until(link, deadlines)} and was not renewed"
    return False, "unreachable"


def uncovered(archive: Mapping, contents: Mapping, times: Iterable[int], deadlines, verifiers,
              trusted_keys, evidence_deps: Mapping) -> list[tuple]:
    """Deadline soundness check: every (record, t, reason) where the evidence is not sound."""
    keys = list(trusted_keys)
    memo: dict = {}   # one batch signature is shared by many links: verify it once per call

    def cached(alg, fn):
        def verify(pk, msg, sig):
            k = (alg, pk, msg, sig)
            if k not in memo:
                memo[k] = fn(pk, msg, sig)
            return memo[k]
        return verify
    verifiers = {alg: cached(alg, fn) for alg, fn in verifiers.items()}
    out = []
    for t in times:
        for rid, chain in archive.items():
            ok, why = verify_chain(contents.get(rid), chain, t, deadlines, verifiers, keys, evidence_deps[rid])
            if not ok:
                out.append((rid, t, why))
    return out
