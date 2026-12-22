"""CycloneDX 1.6 CBOM output, a detached signature over it, and precision/recall.

One component per algorithm found, with every place it was found as an evidence
occurrence (for compiled files with what gave it away, binary.py), and NIST's end date
where NIST IR 8547 gives one (nist.py). A scheme built on another primitive (ML-DSA on SHAKE, SLH-DSA on SHA-2) gets a
``dependencies`` edge to it, so whoever plans from the CBOM sees what a break of the inner
primitive reaches even though no record or source line names it. The signature is ML-DSA-87 (pqcore) over the canonical JSON (sorted keys, no
spaces), stored next to the CBOM; it uses the same Signer interface as LeakTrace receipts.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Iterable

from . import __version__, nist
from .scan import Finding


# What each scheme is built on, from the standard that defines it. Only fixed choices are
# listed: HKDF and ECDSA take their hash as a parameter, which the scanner does not see.
CONSTITUENTS: dict[str, tuple[str, ...]] = {
    "ML-KEM-768": ("SHA3-256", "SHA3-512", "SHAKE-128", "SHAKE-256"),    # FIPS 203
    "ML-KEM-1024": ("SHA3-256", "SHA3-512", "SHAKE-128", "SHAKE-256"),   # FIPS 203
    "ML-DSA-65": ("SHAKE-128", "SHAKE-256"),                             # FIPS 204
    "ML-DSA-87": ("SHAKE-128", "SHAKE-256"),                             # FIPS 204
    "SLH-DSA-SHA2-128s": ("SHA-256",),                                   # FIPS 205, category 1
    "SLH-DSA-SHA2-192s": ("SHA-256", "SHA-512"),                         # FIPS 205, categories 3 and 5
    "SLH-DSA-SHA2-256s": ("SHA-256", "SHA-512"),
}
_PRIMITIVE = {"SHAKE-128": "xof", "SHAKE-256": "xof"}


def _ref(alg: str) -> str:
    return "crypto/algorithm/" + alg.lower()


def canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def to_cyclonedx(findings: Iterable[Finding], target: str, timestamp: str | None = None) -> dict:
    by_alg: dict[str, list[Finding]] = {}
    for f in findings:
        by_alg.setdefault(f.algorithm, []).append(f)
    components = []
    for alg in sorted(by_alg):
        rule = by_alg[alg][0].rule
        props = {"primitive": rule.primitive}
        if rule.level is not None:
            props["nistQuantumSecurityLevel"] = rule.level
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": _ref(alg),
            "name": alg,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "properties": [{"name": "ecdat:quantum", "value": rule.quantum}, {"name": "ecdat:nist-ir-8547", "value": nist.words(alg)}],
            "evidence": {"occurrences": [{"location": f.path, "line": f.line} if f.how == "source" else
                                         {"location": f.path, "additionalContext": f"{f.how}: {f.detail}"} | ({"offset": f.offset} if f.offset else {})
                                         for f in sorted(by_alg[alg], key=lambda f: (f.path, f.line, f.how))]},
        })
    edges = {alg: CONSTITUENTS[alg] for alg in sorted(by_alg) if alg in CONSTITUENTS}
    for alg in sorted({c for parts in edges.values() for c in parts} - set(by_alg)):
        components.append({   # not seen in the source: present because a scheme above is built on it
            "type": "cryptographic-asset", "bom-ref": _ref(alg), "name": alg,
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": _PRIMITIVE.get(alg, "hash")}},
            "properties": [{"name": "ecdat:quantum", "value": "ok"}, {"name": "ecdat:nist-ir-8547", "value": nist.words(alg)},
                           {"name": "ecdat:source", "value": "constituent"}],
        })
    dependencies = [{"ref": _ref(a), "dependsOn": [_ref(c) for c in parts]} for a, parts in edges.items()]
    serial = uuid.UUID(bytes=hashlib.sha256(canonical({"t": target, "c": components, "d": dependencies})).digest()[:16], version=5)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial.urn,
        "version": 1,
        "metadata": {
            "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "ecdat", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "target", "name": target},
        },
        "components": components,
        "dependencies": dependencies,
    }


def sign(doc: dict, signer) -> dict:
    from leaktrace.receipts import key_id
    return {"alg": signer.alg, "key_id": key_id(signer.alg, signer.public_key()).hex(),
            "signature": signer.sign(canonical(doc)).hex()}


def verify(doc: dict, sig: dict, public_key: bytes) -> bool:
    from leaktrace.receipts import VERIFIERS, key_id
    verifier = VERIFIERS.get(sig.get("alg"))
    try:
        return (verifier is not None and key_id(sig["alg"], public_key).hex() == sig["key_id"]
                and verifier(public_key, canonical(doc), bytes.fromhex(sig["signature"])))
    except (KeyError, ValueError):
        return False


def precision_recall(findings: Iterable[Finding], truth: Iterable[tuple[str, int, str]]) -> dict:
    """Matches on (path, line, algorithm)."""
    found = {(f.path, f.line, f.algorithm) for f in findings}
    truth = set(map(tuple, truth))
    tp = len(found & truth)
    return {"tp": tp, "fp": len(found - truth), "fn": len(truth - found),
            "precision": tp / len(found) if found else 1.0,
            "recall": tp / len(truth) if truth else 1.0,
            "false_positives": sorted(found - truth), "missed": sorted(truth - found)}
