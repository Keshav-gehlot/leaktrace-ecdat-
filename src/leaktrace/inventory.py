"""Evidence-dependency map: which evidence record rests on which CBOM component.

Joins LeakTrace to ECDAT (docs/NOVELTY.md section 7.1). ``refs`` reads the component
references out of an ECDAT CBOM, ``depends_on`` names the algorithms one evidence record
(receipt, signed tree head, cosignature, wrapped key) rests on, and ``map_record`` turns
those into CBOM references. An algorithm the inventory does not list is refused: evidence
nobody inventoried would otherwise silently miss its renewal deadline.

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


def depends_on(record) -> frozenset[tuple[str, str]]:
    """(algorithm, role) pairs the record rests on."""
    if isinstance(record, (Receipt, SignedTreeHead, Cosignature)):
        return frozenset({(record.alg, SIGN), (LOG_HASH, HASH)})
    if isinstance(record, WrappedKey):   # pqcore.wrap: ML-KEM, HKDF-SHA-256, AES-256-GCM
        return frozenset({(record.alg, KEM), ("HKDF", KDF), ("SHA-256", HASH), ("AES-GCM", AEAD)})
    raise TypeError(f"not an evidence record: {type(record).__name__}")


def map_record(record, cbom: Mapping) -> frozenset[tuple[str, str]]:
    """(bom-ref, role) pairs for one record; UnmappedAlgorithm if any is not in the CBOM."""
    known, deps = refs(cbom), depends_on(record)
    missing = sorted(a for a, _ in deps if a.lower() not in known)
    if missing:
        raise UnmappedAlgorithm(f"not in the inventory: {', '.join(missing)}")
    return frozenset((known[a.lower()], role) for a, role in deps)


def affected(records: Mapping, cbom: Mapping, at_risk: Iterable[str]) -> list:
    """Ids of the records that depend on any of the ``at_risk`` bom-refs, in input order."""
    risk = set(at_risk)
    return [rid for rid, r in records.items() if risk & {ref for ref, _ in map_record(r, cbom)}]


def policy(cbom: Mapping, deadlines_by_ref: Mapping[str, int]) -> dict[str, int]:
    """Deadlines keyed the way renewal.py looks them up (by algorithm name).

    A component without a deadline is left out, so renewal raises on it instead of guessing."""
    out = {}
    unknown = set(deadlines_by_ref) - set(refs(cbom).values())
    if unknown:
        raise UnmappedAlgorithm(f"deadline for a component not in the inventory: {', '.join(sorted(unknown))}")
    for c in cbom.get("components", ()):
        if c["bom-ref"] in deadlines_by_ref:
            out[c["name"]] = out[c["name"].lower()] = deadlines_by_ref[c["bom-ref"]]
    return out


def evidence_origin(record, content: bytes, created: int, cbom: Mapping) -> Link:
    """First link of the record's renewal chain, with its dependencies checked against the CBOM."""
    map_record(record, cbom)
    return origin(content, created, LOG_HASH, depends_on(record))
