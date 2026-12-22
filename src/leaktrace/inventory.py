"""Evidence-dependency map: which evidence record rests on which CBOM component.

Joins LeakTrace to ECDAT (docs/NOVELTY.md section 7.1). ``refs`` reads the component
references out of an ECDAT CBOM, ``depends_on`` names the algorithms one evidence record
(receipt, signed tree head, cosignature, wrapped key) rests on, and ``map_record`` turns
those into CBOM references. An algorithm the inventory does not list is refused: evidence
nobody inventoried would otherwise silently miss its renewal deadline.

A receipt names its signature algorithm but not what that algorithm is built on. The CBOM's
``dependencies`` edges supply it (ML-DSA rests on SHAKE, FIPS 204), so a deadline on the inner
primitive reaches the evidence. This is what the inventory adds over reading the ``alg`` field
of each record; ``scripts/planner_baselines.py`` measures where the two differ.

Deadlines are given per CBOM reference (``policy``) and always come from the caller.
A wrapped key is mapped so its exposure is visible, but renewal cannot repair it: re-signing
keeps evidence verifiable, it does not keep an old ciphertext secret.
"""

from __future__ import annotations

from typing import Iterable, Mapping

from .pqcore import WrappedKey
from .receipts import Receipt
from .renewal import HASH, SIGN, Link, origin
from .witness import Cosignature, SignedTreeHead

KEM, KDF, AEAD = "kem", "kdf", "ae"
LOG_HASH = "SHA-384"   # merkle.DEFAULT_HASHER; also names keys (receipts.key_id)


class UnmappedAlgorithm(ValueError):
    """Evidence depends on an algorithm the inventory does not list."""


def refs(cbom: Mapping) -> dict[str, str]:
    """Lower-cased algorithm name -> bom-ref, for every cryptographic asset in the CBOM."""
    return {c["name"].lower(): c["bom-ref"] for c in cbom.get("components", ())
            if c.get("type") == "cryptographic-asset"}


def _edges(cbom: Mapping) -> dict[str, Iterable[str]]:
    return {d["ref"]: d.get("dependsOn", ()) for d in cbom.get("dependencies", ())}


def _closure(ref: str, edges: Mapping[str, Iterable[str]]) -> set[str]:
    """The component and everything it is built on."""
    out, todo = set(), [ref]
    while todo:
        r = todo.pop()
        if r not in out:
            out.add(r)
            todo.extend(edges.get(r, ()))
    return out


def depends_on(record) -> frozenset[tuple[str, str]]:
    """(algorithm, role) pairs the record rests on directly, from the record alone: also what
    ``renewal.verify_chain`` compares a chain against."""
    if isinstance(record, (Receipt, SignedTreeHead, Cosignature)):
        ack = getattr(record, "ack", None)   # an acknowledged receipt also rests on the recipient's scheme
        return frozenset({(record.alg, SIGN), (LOG_HASH, HASH)} | ({(ack.alg, SIGN)} if ack else set()))
    if isinstance(record, WrappedKey):   # pqcore.wrap: ML-KEM, HKDF-SHA-256, AES-256-GCM
        return frozenset({(record.alg, KEM), ("HKDF", KDF), ("SHA-256", HASH), ("AES-GCM", AEAD)})
    raise TypeError(f"not an evidence record: {type(record).__name__}")


def map_record(record, cbom: Mapping) -> frozenset[tuple[str, str]]:
    """(bom-ref, role) pairs for one record, constituents included; UnmappedAlgorithm if any
    is not in the CBOM. A constituent keeps the role of the scheme built on it: when SHAKE
    falls, an ML-DSA signature falls, but the record's content is still bound by its hash."""
    known, deps = refs(cbom), depends_on(record)
    missing = sorted(a for a, _ in deps if a.lower() not in known)
    if missing:
        raise UnmappedAlgorithm(f"not in the inventory: {', '.join(missing)}")
    edges = _edges(cbom)
    out = {(r, role) for a, role in deps for r in _closure(known[a.lower()], edges)}
    stray = sorted({r for r, _ in out} - set(known.values()))
    if stray:
        raise UnmappedAlgorithm(f"dependency on a component not in the inventory: {', '.join(stray)}")
    return frozenset(out)


def affected(records: Mapping, cbom: Mapping, at_risk: Iterable[str]) -> list:
    """Ids of the records that depend on any of the ``at_risk`` bom-refs, in input order."""
    risk = set(at_risk)
    return [rid for rid, r in records.items() if risk & {ref for ref, _ in map_record(r, cbom)}]


def policy(cbom: Mapping, deadlines_by_ref: Mapping[str, int]) -> dict[str, int]:
    """Effective deadlines keyed the way renewal.py looks them up (by algorithm name): the
    earliest deadline of the component and of everything it is built on. The same map serves the
    renewal links, so a deadline on SHA-512 also reaches an SLH-DSA-SHA2-256s renewal.

    A component without a deadline, its own or a constituent's, is left out, so renewal raises
    on it instead of guessing."""
    out, edges = {}, _edges(cbom)
    unknown = set(deadlines_by_ref) - set(refs(cbom).values())
    if unknown:
        raise UnmappedAlgorithm(f"deadline for a component not in the inventory: {', '.join(sorted(unknown))}")
    for c in cbom.get("components", ()):
        parts = _closure(c["bom-ref"], edges)
        if parts <= set(deadlines_by_ref):
            out[c["name"]] = out[c["name"].lower()] = min(deadlines_by_ref[r] for r in parts)
    return out


def evidence_origin(record, content: bytes, created: int, cbom: Mapping) -> Link:
    """First link of the record's renewal chain, with its dependencies checked against the CBOM."""
    map_record(record, cbom)
    return origin(content, created, LOG_HASH, depends_on(record))
