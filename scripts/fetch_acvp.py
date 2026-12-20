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


SLH_SETS = ["SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigVer-FIPS205", "SLH-DSA-sigGen-FIPS205"]
SLH_PARAMS = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s")
SIGGEN_PER_SET = 3  # signing 128s/192s takes seconds; three deterministic vectors per set


def main_slh() -> None:
    """SLH-DSA (FIPS 205) vectors for the two parameter sets LeakTrace uses -> slh_vectors.json."""
    local = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    sources, cases = [], {}
    for name in SLH_SETS:
        data, url, digest = load(name, local)
        sources.append({"set": name, "url": url, "sha256": digest, "vsId": data.get("vsId"), "revision": data.get("revision")})
        for g in data["testGroups"]:
            ps = g["parameterSet"]
            if ps not in SLH_PARAMS:
                continue
            tag = ps.lower()
            if name == "SLH-DSA-keyGen-FIPS205":
                cases[f"{tag}_keygen"] = [{"tcId": t["tcId"], "skSeed": t["skSeed"], "skPrf": t["skPrf"],
                                           "pkSeed": t["pkSeed"], "pk": t["pk"]} for t in g["tests"]]
            elif g.get("signatureInterface") != "external" or g.get("preHash") != "pure":
                continue
            elif name == "SLH-DSA-sigVer-FIPS205":
                cases[f"{tag}_sigver"] = [{"tcId": t["tcId"], "pk": t["pk"], "message": t["message"],
                                           "context": t.get("context", ""), "signature": t["signature"],
                                           "testPassed": t["testPassed"], "reason": t.get("reason")} for t in g["tests"]]
            elif name == "SLH-DSA-sigGen-FIPS205" and g.get("deterministic"):
                cases[f"{tag}_siggen"] = [{"tcId": t["tcId"], "sk": t["sk"], "message": t["message"],
                                           "context": t.get("context", ""), "signature": t["signature"]}
                                          for t in g["tests"]][:SIGGEN_PER_SET]
    want = {f"{p.lower()}_{k}" for p in SLH_PARAMS for k in ("keygen", "sigver", "siggen")}
    if want - cases.keys() or any(not v for v in cases.values()):
        sys.exit(f"SLH-DSA groups missing or empty: {sorted(want - cases.keys())}")
    doc = {"note": "NIST ACVP vectors (FIPS 205: SHA2-128s, SHA2-192s, SHA2-256s; external interface, pure), extracted by scripts/fetch_acvp.py --slh",
           "extracted": datetime.datetime.now(datetime.timezone.utc).date().isoformat(), "sources": sources, "cases": cases}
    (OUT / "slh_vectors.json").write_text(json.dumps(doc, indent=1) + "\n")
    print({k: len(v) for k, v in cases.items()})


if __name__ == "__main__":
    if "--slh" in sys.argv:
        sys.argv.remove("--slh")
        main_slh()
    else:
        main()
