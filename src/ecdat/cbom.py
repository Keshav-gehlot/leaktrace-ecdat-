"""CycloneDX 1.6 CBOM output, a detached signature over it, and precision/recall.

One component per algorithm found, with every place it was found as an evidence
occurrence. The signature is Ed25519 over the canonical JSON (sorted keys, no spaces),
stored next to the CBOM; it uses the same Signer interface as LeakTrace receipts, so it
moves to ML-DSA-65 with them.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Iterable

from . import __version__
from .scan import Finding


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
            "bom-ref": "crypto/algorithm/" + alg.lower(),
            "name": alg,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "properties": [{"name": "ecdat:quantum", "value": rule.quantum}],
            "evidence": {"occurrences": [{"location": f.path, "line": f.line}
                                         for f in sorted(by_alg[alg], key=lambda f: (f.path, f.line))]},
        })
    serial = uuid.UUID(bytes=hashlib.sha256(canonical({"t": target, "c": components})).digest()[:16], version=5)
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
