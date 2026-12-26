"""Turn committed experiment output into the numbers the paper prints.

docs/paper/results_defaults.tex defines every result macro as "not measured". This script
reads renewal_synthetic.csv, search_*.csv, leak_formats.csv, looks_cost.csv and beside_*.csv in docs/paper/generated/ and writes results.tex there,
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
              "scheduled-rehash-1y": "RehashOne", "deadline-all": "DeadlineAll", "inventory-driven": "Planner"}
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
        out[f"RenewalFairRatio{mname}"] = number(means["deadline-all", m] / means["inventory-driven", m])
    return out


def wilson(hits: int, of: int) -> str:
    """95% interval of a share, in percent (Wilson's score interval, which also works for 0 of n)."""
    z, p = 1.959964, hits / of
    mid, half = p + z * z / (2 * of), z * math.sqrt(p * (1 - p) / of + z * z / (4 * of * of))
    low, high = (100 * max(0, (mid + d) / (1 + z * z / of)) for d in (-half, half))
    return f"{low:.1f}--{high:.1f}" + r"\%"


FILES = {1: "One", 10: "Ten", 11: "Eleven", 100: "Hundred", 111: "Hundreds", 1000: "Thousand", 1111: "Thousands", 111111: "HundredThousands"}
HIDDEN = {10**3: "Thousand", 10**6: "Million", 10**12: "Trillion", 2**64: "Word"}
PLACES = (("Person", "one_person"), ("Pair", "two_together"), ("Alone", "one_of_two_alone"), ("Three", "three_together"))


def search_macros(runs: list[dict], framing: list[dict], price: list[dict], fixed: list[dict]) -> dict[str, str]:
    """Counted comparisons: simulated searches, and the calculated price of a later number and of one strict rule."""
    if [int(r["files_compared"]) for r in runs] != [1, 10, 100, 1000] or len({r["documents"] for r in runs + framing}) != 1 or len(framing) != 1:
        raise ValueError("the search experiment is incomplete or mixes runs of different sizes")
    f = framing[0]
    out = {"SearchStamp": r"\SYN{}", "SearchDocuments": number(int(f["documents"])), "SearchFrameFiles": f["files_used"],
           "SearchFrameScore": number(int(f["fits_if_the_answer_is_a_score"])), "SearchFrameCounted": number(int(f["anybody_innocent_named_if_counted"]))}
    for r in runs:
        name = "Search" + FILES[int(r["files_compared"])]
        out |= {name + "Fixed": number(int(r["one_rule"])), name + "Expected": r["one_rule_expected_percent"] + r"\%", name + "Counted": number(int(r["counted"]))}
    last = runs[-1]
    out |= {f"SearchThousand{k}Interval": wilson(int(last[c]), int(last["documents"])) for k, c in (("Fixed", "one_rule"), ("Counted", "counted"))}
    for what, rows, names, first in (("Price", price, FILES, "number"), ("Fixed", fixed, HIDDEN, "hidden")):
        for r in rows:
            if name := names.get(int(r[first])):
                out |= {f"{what}{name}{k}": r[c] for k, c in PLACES}
    return out


WAYS = {"text": "Text", "pdf": "Pdf", "retyped": "Retyped", "photo": "Photo", "scan": "Scan"}
WHO = {"one": "One", "swaps": "Swaps", "two": "Two"}


def format_macros(rows: list[dict]) -> dict[str, str]:
    """Leakers found after a marked copy went through a file format, a photo or a scan: percent at number 1 / at number 1,111."""
    cell = {(r["way"], r["who"], int(r["number"])): r for r in rows}
    if len(cell) != len(rows) or set(cell) != {(w, k, n) for w in WAYS for k in WHO for n in (1, 11, 111, 1111)} or \
            len({(r["documents"], r["places"], r["judged"]) for r in rows}) != 1:
        raise ValueError("the format experiment is incomplete or mixes runs of different sizes")
    r0, wrong = rows[0], [int(cell[w, "one", 1]["read_wrongly"]) for w in WAYS]
    share = lambda r: f"{100 * int(r['reported']) / int(r['judged']):.1f}".removesuffix(".0")
    out = {"FormatStamp": r"\SYN{}", "FormatDocuments": r0["documents"], "FormatPlaces": number(int(r0["places"])), "FormatJudged": number(int(r0["judged"])),
           "FormatAll": number(sum(int(r["judged"]) for r in rows)), "FormatOnlyOthers": number(sum(int(r["only_others"]) for r in rows)),
           "FormatLeastWrong": number(min(wrong)), "FormatMostWrong": number(max(wrong))}
    for w, name in WAYS.items():
        r = cell[w, "one", 1]
        out[f"Format{name}Lost"] = f"{100 * int(r['not_read']) / int(r['places']):.1f}"
        out |= {f"Format{name}{WHO[k]}": f"{share(cell[w, k, 1])} / {share(cell[w, k, 1111])}" for k in WHO}
    return out


def cost_macros(rows: list[dict]) -> dict[str, str]:
    """What a counted comparison costs: mean and 95% interval over the runs."""
    runs = sorted({r["run"] for r in rows})
    def values(what: str, n: int) -> list[float]:
        got = {r["run"]: float(r["value"]) for r in rows if r["what"] == what and int(r["number"]) == n}
        if sorted(got) != runs:
            raise ValueError(f"{what} at number {n} is not there for every run")
        return list(got.values())
    def shown(what: str, n: int, scale: float = 1, digits: int = 2) -> str:
        mean, half = mean_ci([v * scale for v in values(what, n)])
        return f"${mean:.{digits}f}\\pm{half:.{digits}f}$"
    files = max(int(r["number"]) for r in rows)
    one = lambda what: {round(v) for v in values(what, files)}.pop()
    marks = [n for n in (1, 10, 100, 1000) if n <= files]
    out = {"CostStamp": r"\SYN{}", "CostRuns": str(len(runs)), "CostFiles": number(files), "CostComparisons": number(files * len(runs)),
           "CostLeakers": number(sum(values("leakers_reported", files))), "CostLeakersOf": str(len(marks) * len(runs)), "CostOthers": number(sum(values("others_reported", files))),
           "CostLogBytes": number(one("log_entry_bytes")), "CostSignatureBytes": number(one("signature_bytes")),
           "CostSign": shown("sign_seconds", files, 1000) + "~ms", "CostVerify": shown("verify_seconds", files, 1000) + "~ms"}
    for n, name in ((1, "One"), (1000, "Thousand")):
        out |= {f"Cost{name}Number": shown("number_seconds", n), f"Cost{name}Compare": shown("compare_seconds", n), f"Cost{name}Package": shown("package_bytes", n, 1e-6),
                f"Cost{name}Check": shown("check_seconds", n)}
    return out


def beside_macros(base: list[dict], helper: list[dict], price: list[dict]) -> dict[str, str]:
    """Fair baselines, an innocent person beside a helper, and what the stricter rule costs."""
    if [int(r["files"]) for r in base] != [1, 10, 100, 1000, 100000] or len(helper) != 3 or len(price) != 10 or len({r["documents"] for r in helper}) != 1:
        raise ValueError("the experiment on innocent people beside a helper is incomplete")
    out = {"BesideStamp": r"\SYN{}", "BesideDocuments": number(int(helper[0]["documents"])), "FoundDocuments": number(int(price[0]["documents"]))}
    for r, n in zip(base, ("One", "Ten", "Hundred", "Thousand", "Most")):
        out |= {f"Base{n}{k}": r[c] + r"\%" for k, c in (("Alike", "alike"), ("Planned", "planned"), ("First", "said_to_be_first"), ("Counted", "counted"))}
    for r, n in zip(helper, ("Short", "Middle", "Long")):
        out |= {f"Beside{n}Places": r["places"], f"Beside{n}Strict": r["stricter_rule"],
                f"Beside{n}Seen": f"{100 * int(r['simulated_within_10']) / int(r['documents']):.1f}" + r"\%"}
        out |= {f"Beside{n}{k}": r[c] + r"\%" for k, c in (("One", "after_1"), ("Ten", "after_10"), ("Hundred", "after_100"), ("Thousand", "after_1000"))}
    for r, n in zip(price, "ABCDEFGHIJ"):
        out |= {f"Found{n}Places": r["places"], f"Found{n}Worst": number(int(r["found_worst"])), f"Found{n}Errors": number(int(r["found_worst_with_errors"]))}
    return out


def render(paper: Path) -> str:
    def rows(name: str) -> list[dict]:
        with open(paper / "generated" / name, newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    macros = renewal_macros(rows("renewal_synthetic.csv")) | search_macros(*(rows(f"search_{n}.csv") for n in ("synthetic", "framing", "price", "fixed")))
    macros |= format_macros(rows("leak_formats.csv")) | cost_macros(rows("looks_cost.csv")) \
        | beside_macros(*(rows(f"beside_{n}.csv") for n in ("baselines", "helper", "price")))
    defined = set(re.findall(r"\\newcommand\{\\Res(\w+)\}", (paper / "results_defaults.tex").read_text(encoding="utf-8")))
    if missing := set(macros) - defined:
        raise ValueError(f"not in results_defaults.tex: {sorted(missing)}")
    head = "% Written by scripts/paper_stats.py from the .csv files beside it. Do not edit.\n"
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
