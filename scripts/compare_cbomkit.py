"""Compare ECDAT with CBOMkit (IBM Research, now PQCA) on files whose cryptography is known.

    python scripts/compare_cbomkit.py --cbomkit CLI --theirs SONAR_CRYPTOGRAPHY_CHECKOUT [--jar bcprov.jar ...]

Two sets, each made by one side for itself, so each favours the side that made it:
  theirs   CBOMkit's own rule tests (Java, Python, Go). A note marks the call each test is about, other
           calls in the file are not marked: only "found or missed" can be scored, no false alarms.
  ours     ECDAT's fixtures (tests/fixtures/ecdat_*). Every call is listed, so what a tool names beyond
           the list is printed too, to be looked at: it is not always wrong. One of the two was written
           after ECDAT had missed those forms. C is left out: the CBOMkit build used here reads no C.
Scored per file and algorithm family (SHA-256 in one file is one item, however often it is called). RSA with SHA-256
is two items. ECDSA, ECDH and the NIST curves are one family, because the tools name the same key differently.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ecdat.rules import BY_NAME                 # noqa: E402
from ecdat.scan import scan                     # noqa: E402

FAMILIES = {name: re.compile(p, re.I) for name, p in {
    "ML-KEM": r"ML-?KEM", "ML-DSA": r"ML-?DSA", "SLH-DSA": r"SLH-?DSA", "EC (NIST curves)": r"EC-?DSA|ECDH|\bECC?\b|secp\d+r1|ECIES|ECMQV", "Ed25519": r"Ed25519", "Ed448": r"Ed448",
    "X25519": r"X25519", "X448": r"X448", "DSA": r"(?<![A-Z])(?<!ML-)(?<!SLH-)DSA", "RSA": r"RSA", "DH": r"\b(FF)?DH\b|Diffie", "3DES": r"3DES|TripleDES|DESede", "DES": r"(?<!3)(?<!Triple)DES(?!ede)",
    "AES": r"AES", "RC4": r"\bA?RC4\b|ARCFOUR", "ChaCha20": r"ChaCha", "MD5": r"MD5", "SHA-1": r"SHA-?1(?!\d)", "SHA-224": r"SHA-?224|SHA-?512/224", "SHA-256": r"SHA-?256|SHA-?512/256", "SHA-384": r"SHA-?384",
    "SHA-512": r"SHA-?512(?!/)", "SHA-3": r"SHA-?3(?!\d)|SHAKE|KMAC|Keccak", "HKDF": r"HKDF", "PBKDF2": r"PBKDF2", "scrypt": r"scrypt", "Argon2": r"Argon2",
    # families only CBOMkit names
    "HMAC": r"HMAC", "CMAC": r"CMAC", "GMAC": r"GMAC", "Poly1305": r"Poly1305", "Camellia": r"Camellia", "Blowfish": r"Blowfish", "CAST": r"CAST-?[56]", "SEED": r"\bSEED\b", "IDEA": r"\bIDEA\b", "RC2": r"\bRC2\b",
    "SM2": r"\bSM2", "SM3": r"\bSM3", "SM4": r"\bSM4", "BLAKE": r"BLAKE", "RIPEMD": r"RIPEMD", "Whirlpool": r"Whirlpool", "Twofish": r"Twofish", "Serpent": r"Serpent", "Salsa20": r"Salsa", "ARIA": r"\bARIA\b",
    "MD2/MD4": r"\bMD[24]\b", "Fernet": r"Fernet", "Brainpool": r"Brainpool", "ElGamal": r"ElGamal", "Skein": r"Skein", "Ascon": r"Ascon", "bcrypt": r"bcrypt", "GOST": r"GOST"}.items()}
NOTE = re.compile(r"Noncompliant[^{\n]*\{\{\((\w+)\) ([^}]*)\}\}")


def families(name: str) -> set[str]:
    name = re.sub(r"(SLH-?DSA)-(SHA2|SHAKE)-\d+[sf]", r"\1", name, flags=re.I)          # the hash inside the scheme's own name
    return {f for f, p in FAMILIES.items() if p.search(name)}


KNOWN = set().union(*(families(n) for n in BY_NAME)) - {"Poly1305"}


def ecdat(root: Path) -> tuple[dict[str, set], set[str]]:
    out, open_ = collections.defaultdict(set), set()
    for f in scan(root):
        out[f.path] |= families(f.algorithm)
        if f.algorithm == "UNRESOLVED":
            open_.add(f.path)
    return out, open_


def cbomkit(cli: Path, root: Path, tmp: Path) -> dict[str, set]:
    bom = tmp / "bom.json"
    subprocess.run([str(cli), "scan", "code", "-o", str(bom), str(root)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300, env=os.environ | {"LC_ALL": "C.UTF-8"})
    out = collections.defaultdict(set)
    for c in json.loads(bom.read_text(encoding="utf-8")).get("components", []):
        words = f"{c['name']} {c.get('cryptoProperties', {}).get('algorithmProperties', {}).get('algorithmFamily', '')}"
        for o in c.get("evidence", {}).get("occurrences", []):
            out[o["location"]] |= families(words)
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cbomkit", type=Path, required=True)
    ap.add_argument("--theirs", type=Path, required=True)
    ap.add_argument("--jar", type=Path, action="append", default=[], help="libraries the Java tests use, which CBOMkit needs to resolve types")
    a = ap.parse_args()
    rows, missed = [], {"ECDAT": collections.Counter(), "CBOMkit": collections.Counter()}
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for lang in ("java", "python", "go"):
            work = tmp / lang
            shutil.copytree(a.theirs / lang / "src/test/files/rules/detection", work)
            if lang == "java" and a.jar:
                (work / "target").mkdir()
                for j in a.jar:
                    shutil.copy(j, work / "target")
            truth = collections.defaultdict(set)
            for f in sorted(work.rglob("*")):
                if f.is_file() and f.suffix != ".jar":
                    for kind, name in NOTE.findall(f.read_text(encoding="utf-8", errors="replace")):
                        truth[f.relative_to(work).as_posix()] |= families(name)
            (we, open_), they = ecdat(work), cbomkit(a.cbomkit, work, tmp)
            (work / "target").exists() and shutil.rmtree(work / "target")
            groups = collections.defaultdict(list)
            for f, fams in truth.items():
                groups[f"{lang}/{f.split('/')[0] if '/' in f else '.'}"] += [(f, x) for x in fams]
            for g, items in sorted(groups.items()):
                inside = [i for i in items if i[1] in KNOWN]
                rows.append((g, len(items), sum(x in we[f] for f, x in items), sum(x in they[f] for f, x in items), len(inside), sum(x in we[f] for f, x in inside),
                             sum(x not in we[f] and f in open_ for f, x in inside)))
                missed["ECDAT"].update(f"{lang} {x}" for f, x in inside if x not in we[f])
                missed["CBOMkit"].update(f"{lang} {x}" for f, x in items if x not in they[f])
        print("CBOMkit's own rule tests: items found\n\n| Files | Items | ECDAT | CBOMkit | Items ECDAT has a rule for | ECDAT | Missed, but the file is reported as not resolved |\n|---|---|---|---|---|---|---|")
        for r in [*rows, ("all", *(sum(c) for c in list(zip(*rows))[1:]))]:
            print("| " + " | ".join(map(str, r)) + " |")
        for who, c in missed.items():
            print(f"\n{who} missed most: " + ", ".join(f"{k} {n}" for k, n in c.most_common(12)))
        print("\nECDAT's fixtures without C: items found\n\n| Set | Items | ECDAT | CBOMkit |\n|---|---|---|---|")
        said = []
        for name in ("ecdat_seeded", "ecdat_call_forms"):
            src, work = ROOT / "tests/fixtures" / name, tmp / name
            shutil.copytree(src, work, ignore=shutil.ignore_patterns("*.c", "*.h"))
            truth, all_ = collections.defaultdict(set), json.loads((src / "ground_truth.json").read_text())
            for f, _, alg in all_:
                if not f.endswith((".c", ".h")):
                    truth[f] |= families(alg)
            (we, _), they = ecdat(work), cbomkit(a.cbomkit, work, tmp)
            n = sum(map(len, truth.values()))
            print(f"| {name} | {n} | " + " | ".join(str(sum(len(truth[f] & got[f]) for f in list(truth))) for got in (we, they)) + " |")
            for who, got in (("ECDAT", we), ("CBOMkit", they)):
                gone = sorted(f"{f}: {x}" for f in list(truth) for x in truth[f] - got[f])
                extra = sorted(f"{f}: {x}" for f in list(got) for x in (got[f] & KNOWN) - truth[f])
                said.append(f"{name}, {who}: missed {', '.join(gone) or 'nothing'}; named beyond the list: {', '.join(extra) or 'nothing'}")

        print("\n" + "\n".join(f"- {x}" for x in said))


if __name__ == "__main__":
    main()
