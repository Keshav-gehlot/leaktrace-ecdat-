"""python -m ecdat <dir> [-o cbom.json] [--target NAME] [--sign]

Scans <dir>, writes a CycloneDX 1.6 CBOM, and with --sign a detached ML-DSA-87 signature
(<out>.sig.json) using a key generated for this run; the public key is written alongside
so the signature can be checked.
"""

import argparse
import json
from pathlib import Path

from .cbom import sign, to_cyclonedx
from .scan import scan


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ecdat")
    ap.add_argument("root")
    ap.add_argument("-o", "--out", default="cbom.json")
    ap.add_argument("--target", default=None)
    ap.add_argument("--sign", action="store_true")
    a = ap.parse_args(argv)
    findings = scan(a.root)
    doc = to_cyclonedx(findings, a.target or Path(a.root).resolve().name)
    Path(a.out).write_text(json.dumps(doc, indent=2) + "\n")
    if a.sign:
        from leaktrace.pqcore import MLDSASigner
        s = MLDSASigner()
        Path(a.out + ".sig.json").write_text(json.dumps({**sign(doc, s), "public_key": s.public_key().hex()}, indent=2) + "\n")
    for c in doc["components"]:
        q = c["properties"][0]["value"]
        print(f'{c["name"]:<20} {q:<11} {len(c.get("evidence", {}).get("occurrences", ()))} place(s)')
    print(f"{len(findings)} finding(s), {len(doc['components'])} algorithm(s) -> {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
