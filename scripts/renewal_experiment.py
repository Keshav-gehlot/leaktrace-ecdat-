"""[SYNTHETIC] Part B experiment: inventory-driven renewal vs fixed-schedule renewal.

A synthetic archive of release evidence is renewed year by year under six strategies, and
the deadline-soundness checker (``leaktrace.renewal.uncovered``) counts every (record, year)
in which a record's evidence is no longer sound. Deadlines are ILLUSTRATIVE, not NIST
IR 8547 dates; the archive is synthetic. Results go to docs/paper/generated/.

Run: python scripts/renewal_experiment.py [--records 300] [--seeds 3]
"""
import argparse
import csv
import random
import statistics
import time
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

from leaktrace.pqcore import DSA_VERIFIERS, SLHDSASigner
from leaktrace.renewal import (
    HASHES,
    SIGN,
    origin,
    plan_and_renew,
    renew,
    trusted_until,
    uncovered,
)

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "paper" / "generated"

# Illustrative deadlines (year after which the algorithm is no longer trusted). Not NIST values.
DEADLINES = {"RSA": 2031, "Ed25519": 2031, "SHA-1": 2029, "SHA-256": 2040, "SHA3-384": 2070,
             "ml-dsa-65": 2060, "ml-dsa-87": 2055, "slh-dsa-sha2-128s": 2080, "slh-dsa-sha2-256s": 2080}
PROFILES = [  # (share, hash, signature) of evidence as issued
    (0.6, "SHA-256", "Ed25519"),
    (0.2, "SHA-256", "ml-dsa-65"),
    (0.2, "SHA-1", "RSA"),
]
YEARS = range(2026, 2050)
HASH_PREF = ["SHA-256", "SHA3-384"]
# name -> (period in years, renewal kind); None = decided every year: deadline-all by the end dates
# alone (see deadline_kind), inventory-driven by the planner
STRATEGIES = {
    "none": (0, None),
    "scheduled-timestamp-3y": (3, "timestamp"),
    "scheduled-rehash-3y": (3, "rehash"),
    "scheduled-rehash-1y": (1, "rehash"),
    "deadline-all": (1, None),
    "inventory-driven": (1, None),
}


def make_archive(n, rng):
    archive, contents = {}, {}
    for i in range(n):
        _, h, s = rng.choices(PROFILES, weights=[p[0] for p in PROFILES])[0]
        content = rng.randbytes(64)
        archive[f"r{i}"] = [origin(content, rng.randint(2026, 2029), h, {(s, SIGN)})]
        contents[f"r{i}"] = content
    return archive, contents


def renewal_hash(now, margin):
    return next(h for h in HASH_PREF if DEADLINES[h] > now + margin)


def deadline_kind(year, margin=1):
    """What an archive with a list of end dates but no inventory must do with every record this year.

    It cannot tell which records use the ending algorithm, so it renews all of them. The date list
    does say whether a hash or only a signature ends, so content is re-read only for a hash.
    """
    ending = {a for a, d in DEADLINES.items() if d == year + margin}
    return ("rehash" if ending & set(HASHES) else "timestamp") if ending else None


# The checker meets the same few renewal signatures for every record and year. Verification is a
# pure function of (key, message, signature), so remembering the answer changes no result.
VERIFIERS = {alg: lru_cache(maxsize=None)(v) for alg, v in DSA_VERIFIERS.items()}


def job(args):
    strategy, n, seed = args
    t0 = time.perf_counter()
    signer = SLHDSASigner("slh-dsa-sha2-256s", seeds=(b"a" * 32, b"b" * 32, b"c" * 32))
    return {"strategy": strategy, "seed": seed, "records": n, **run(strategy, n, seed, signer),
            "seconds": round(time.perf_counter() - t0, 2)}


def run(strategy, n, seed, signer):
    period, kind = STRATEGIES[strategy]
    rng = random.Random(seed)
    archive, contents = make_archive(n, rng)
    deps = {r: c[0].extra_deps for r, c in archive.items()}   # as issued: nobody tampers here
    links = reads = sigs = 0
    for year in YEARS:
        live = {r: c for r, c in archive.items() if c[0].created <= year}
        if strategy == "inventory-driven":
            res = plan_and_renew(live, contents, DEADLINES, now=year, margin=1, signer=signer,
                                 hash_alg=renewal_hash(year, 1), evidence_deps=deps)
            kinds = res.renewed
            sigs += res.signatures
        elif strategy == "deadline-all":
            every = deadline_kind(year)
            kinds = renew(live, [(r, every) for r in live], contents, year, signer, renewal_hash(year, 1)) if every else {}
            sigs += 1 if kinds else 0
        elif period and (year - 2026) % period == period - 1:
            # same lookahead as the planner: the renewal's own algorithms outlive the next renewal
            kinds = renew(live, [(r, kind) for r in live], contents, year, signer, renewal_hash(year, period))
            sigs += 1 if kinds else 0
        else:
            kinds = {}
        links += len(kinds)
        reads += sum(k == "rehash" for k in kinds.values())
    # evidence issued with an algorithm already past its deadline cannot be saved by any
    # strategy; it is counted separately and left out of the soundness figures
    born_expired = {r for r, c in archive.items() if trusted_until(c[0], DEADLINES) <= c[0].created}
    bad = [(r, t) for r, t, _ in uncovered(archive, contents, YEARS, DEADLINES, VERIFIERS,
                                            [signer.public_key()], deps)
           if archive[r][0].created <= t and r not in born_expired]
    return {"born_expired": len(born_expired), "links": links, "content_reads": reads, "signatures": sigs,
            "uncovered_record_years": len(bad), "records_ever_uncovered": len({r for r, _ in bad})}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=300)
    ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    strategies = list(STRATEGIES)
    with ProcessPoolExecutor() as pool:   # independent jobs; "seconds" is per job on a shared machine
        rows = list(pool.map(job, [(s, a.records, seed) for s in strategies for seed in range(a.seeds)]))
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / "renewal_synthetic.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    keys = ["links", "content_reads", "signatures", "uncovered_record_years", "records_ever_uncovered"]
    lines = ["# [SYNTHETIC] Renewal strategies on a synthetic archive",
             "",
             f"Generated by `scripts/renewal_experiment.py --records {a.records} --seeds {a.seeds}`. "
             "Illustrative deadlines, not NIST IR 8547 dates. Renewal signature SLH-DSA-SHA2-256s. Mean over seeds (min–max). "
             f"Records issued with an already-expired algorithm (born_expired, mean "
             f"{statistics.mean(r['born_expired'] for r in rows):.1f}) are excluded from the soundness columns.",
             "",
             "| Strategy | " + " | ".join(keys) + " |",
             "|---" * (len(keys) + 1) + "|"]
    for s in strategies:
        cells = []
        for k in keys:
            v = [r[k] for r in rows if r["strategy"] == s]
            cells.append(f"{statistics.mean(v):.1f} ({min(v)}–{max(v)})")
        lines.append(f"| {s} | " + " | ".join(cells) + " |")
    (OUT / "renewal_synthetic.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
