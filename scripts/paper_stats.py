"""Turn committed experiment output into the numbers the paper prints.

docs/paper/results_defaults.tex defines every result macro as "not measured". This script
reads docs/paper/generated/renewal_synthetic.csv and writes docs/paper/generated/results.tex,
which redefines the macros it has data for. The [SYNTHETIC] stamp comes from here too, so a
synthetic number cannot lose it by hand.

Run: python scripts/paper_stats.py            write results.tex
     python scripts/paper_stats.py --check    exit 1 if results.tex is not what the data gives
"""
import argparse
import csv
import math
import re
import statistics
import sys
from pathlib import Path

PAPER = Path(__file__).resolve().parent.parent / "docs" / "paper"
STRATEGIES = {"none": "None", "scheduled-timestamp-3y": "StampThree", "scheduled-rehash-3y": "RehashThree",
              "scheduled-rehash-1y": "RehashOne", "inventory-driven": "Planner"}
MEASURES = {"links": "Links", "content_reads": "Reads", "signatures": "Sigs",
            "uncovered_record_years": "Gap", "records_ever_uncovered": "Lost"}
# two-sided 95% Student t, 1..30 degrees of freedom; beyond that the last value, which is slightly too wide
T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131,
       2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042]


def mean_ci(values: list[float]) -> tuple[float, float]:
    """Mean and half-width of its 95% confidence interval over runs."""
    if len(values) < 3:
        raise ValueError(f"{len(values)} runs: at least 3 are needed for an interval")
    t = T95[min(len(values) - 1, len(T95)) - 1]
    return statistics.mean(values), t * statistics.stdev(values) / math.sqrt(len(values))


def number(x: float) -> str:
    return f"{x:,.1f}".removesuffix(".0").replace(",", "{,}")


def renewal_macros(rows: list[dict]) -> dict[str, str]:
    seeds = {s: sorted(int(r["seed"]) for r in rows if r["strategy"] == s) for s in STRATEGIES}
    first = seeds["none"]
    if {r["strategy"] for r in rows} != set(STRATEGIES) or len(set(first)) != len(first) \
            or any(v != first for v in seeds.values()):
        raise ValueError("every strategy needs the same runs, once each")
    records = {r["records"] for r in rows}
    if len(records) != 1:
        raise ValueError("runs of different sizes cannot be averaged")
    out = {"RenewalStamp": r"\SYN{}", "RenewalRecords": number(int(records.pop())), "RenewalRuns": str(len(first)),
           "RenewalExcluded": number(statistics.mean(float(r["born_expired"]) for r in rows))}
    means = {}
    for s, sname in STRATEGIES.items():
        for m, mname in MEASURES.items():
            mean, half = mean_ci([float(r[m]) for r in rows if r["strategy"] == s])
            means[s, m] = mean
            out[f"Renewal{sname}{mname}"] = f"${number(mean)}\\pm{half:,.1f}$".replace(",", "{,}").replace("{{,}}", "{,}") if half else f"${number(mean)}$"
    for m, mname in (("links", "Links"), ("content_reads", "Reads"), ("signatures", "Sigs")):
        out[f"RenewalRatio{mname}"] = number(means["scheduled-rehash-1y", m] / means["inventory-driven", m])
    return out


def render(paper: Path) -> str:
    source = paper / "generated" / "renewal_synthetic.csv"
    with open(source, newline="", encoding="utf-8") as f:
        macros = renewal_macros(list(csv.DictReader(f)))
    defined = set(re.findall(r"\\newcommand\{\\Res(\w+)\}", (paper / "results_defaults.tex").read_text(encoding="utf-8")))
    if missing := set(macros) - defined:
        raise ValueError(f"not in results_defaults.tex: {sorted(missing)}")
    head = f"% Written by scripts/paper_stats.py from generated/{source.name}. Do not edit.\n"
    return head + "".join(f"\\renewcommand{{\\Res{k}}}{{{v}}}\n" for k, v in macros.items())


def main(argv=None, paper: Path = PAPER) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    out, text = paper / "generated" / "results.tex", render(paper)
    if a.check:
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            print("results.tex is out of date: run python scripts/paper_stats.py", file=sys.stderr)
            return 1
        return 0
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out} ({text.count('renewcommand')} values)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
