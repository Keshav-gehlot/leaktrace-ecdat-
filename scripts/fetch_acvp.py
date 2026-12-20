"""Extract the NIST ACVP vectors pqcore is tested against into tests/fixtures/acvp/.

Source: usnistgov/ACVP-Server, gen-val/json-files/<set>/internalProjection.json (the file
that holds inputs and expected outputs together). Only the parameter sets LeakTrace uses
are kept: ML-KEM-768/1024 and ML-DSA-65/87.

    python scripts/fetch_acvp.py            # download from raw.githubusercontent.com
    python scripts/fetch_acvp.py DIR        # use files already downloaded to DIR

The fixture records each source URL and the SHA-256 of the downloaded file, so a later
run can tell whether NIST changed the vectors.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files"
SETS = ["ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203", "ML-DSA-keyGen-FIPS204", "ML-DSA-sigVer-FIPS204"]
OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "acvp"


def load(name: str, local: Path | None) -> tuple[dict, str, str]:
    url = f"{BASE}/{name}/internalProjection.json"
    raw = (local / f"{name}-internalProjection.json").read_bytes() if local else urllib.request.urlopen(url, timeout=60).read()
    return json.loads(raw), url, hashlib.sha256(raw).hexdigest()


def main() -> None:
    local = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    OUT.mkdir(parents=True, exist_ok=True)
    sources, cases = [], {}
    for name in SETS:
        data, url, digest = load(name, local)
        sources.append({"set": name, "url": url, "sha256": digest, "vsId": data.get("vsId"), "revision": data.get("revision")})
        for g in data["testGroups"]:
            ps = g["parameterSet"]
            tag = ps.lower().replace("-", "")  # mlkem768, mldsa87, ...
            if ps not in ("ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87"):
                continue
            if name == "ML-KEM-keyGen-FIPS203":
                cases[f"{tag}_keygen"] = [{"tcId": t["tcId"], "d": t["d"], "z": t["z"], "ek": t["ek"]} for t in g["tests"]]
            elif name == "ML-KEM-encapDecap-FIPS203" and g["function"] == "encapsulationKeyCheck":
                cases[f"{tag}_ek_check"] = [{"tcId": t["tcId"], "ek": t["ek"], "testPassed": t["testPassed"], "reason": t.get("reason")} for t in g["tests"]]
            elif name == "ML-DSA-keyGen-FIPS204":
                cases[f"{tag}_keygen"] = [{"tcId": t["tcId"], "seed": t["seed"], "pk": t["pk"]} for t in g["tests"]]
            elif name == "ML-DSA-sigVer-FIPS204" and g["signatureInterface"] == "external" and g["preHash"] == "pure":
                cases[f"{tag}_sigver"] = [{"tcId": t["tcId"], "pk": t["pk"], "message": t["message"], "context": t.get("context", ""),
                                            "signature": t["signature"], "testPassed": t["testPassed"], "reason": t.get("reason")}
                                           for t in g["tests"]]
    missing = {f"{a}_{b}" for a in ("mlkem768", "mlkem1024") for b in ("keygen", "ek_check")}
    missing |= {f"{a}_{b}" for a in ("mldsa65", "mldsa87") for b in ("keygen", "sigver")}
    missing -= cases.keys()
    if missing:
        sys.exit(f"groups not found in the ACVP files: {sorted(missing)}")
    doc = {"note": "NIST ACVP vectors (FIPS 203 / FIPS 204), extracted by scripts/fetch_acvp.py",
           "extracted": datetime.datetime.now(datetime.timezone.utc).date().isoformat(), "sources": sources, "cases": cases}
    (OUT / "pq_vectors.json").write_text(json.dumps(doc, indent=1) + "\n")
    print({k: len(v) for k, v in cases.items()})


if __name__ == "__main__":
    main()
