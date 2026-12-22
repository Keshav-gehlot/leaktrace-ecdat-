"""python -m ecdat <target> [-o cbom.json] [--target NAME] [--sign]

<target> is a folder, one file (program, library, .jar, .apk, certificate) or a container image as
``docker save IMAGE -o image.tar`` writes it (also an OCI layout folder). Writes a CycloneDX 1.6 CBOM,
and with --sign a detached ML-DSA-87 signature (<out>.sig.json) using a key generated for this run;
the public key is written alongside so the signature can be checked.
"""

import argparse
import json
import sys
from pathlib import Path

from . import nist
from .cbom import sign, to_cyclonedx
from .image import NotAnImage, looks_like_image, scan_image
from .scan import scan


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ecdat", description="Finds the cryptography in source code, programs and container images.")
    ap.add_argument("root", metavar="target")
    ap.add_argument("-o", "--out", default="cbom.json")
    ap.add_argument("--target", default=None)
    ap.add_argument("--sign", action="store_true")
    a = ap.parse_args(argv)
    root, skipped = Path(a.root), []
    if not root.exists():
        print(f"ecdat: {root} does not exist", file=sys.stderr)
        return 2
    try:
        findings = (scan_image if looks_like_image(root) else scan)(root, skipped)
    except NotAnImage as e:
        print(f"ecdat: {e}", file=sys.stderr)
        return 2
    doc = to_cyclonedx(findings, a.target or root.resolve().name)
    Path(a.out).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    if a.sign:
        from leaktrace.pqcore import MLDSASigner
        s = MLDSASigner()
        Path(a.out + ".sig.json").write_text(json.dumps({**sign(doc, s), "public_key": s.public_key().hex()}, indent=2) + "\n", encoding="utf-8")
    how = {}
    for f in findings:
        how.setdefault(f.algorithm, {}).setdefault(f.how, []).append(f)
    print(f'{"algorithm":<20} {"class":<11} {nist.SOURCE:<44} where')
    for c in doc["components"]:
        where = ", ".join(f"{k} {len(v)}" for k, v in sorted(how.get(c["name"], {}).items())) or "inside a scheme above"
        print(f'{c["name"]:<20} {c["properties"][0]["value"]:<11} {nist.words(c["name"]):<44} {where}')
    print(f"{len(findings)} finding(s), {len(doc['components'])} algorithm(s) -> {a.out}")
    for name in skipped:
        print(f"not read, too large: {name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
