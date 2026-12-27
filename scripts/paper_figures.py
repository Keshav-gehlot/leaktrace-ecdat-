"""Draw the paper's figure from the committed numbers.

    python scripts/paper_figures.py          docs/paper/figures/price.pdf from generated/search_price.csv and search_fixed.csv (needs matplotlib)

The same numbers give the same file. Colours and dashes are told apart in black and white, too, and every line is named beside it.
"""
import csv
import sys
from pathlib import Path

import matplotlib

matplotlib.use("pdf")
from matplotlib import pyplot as plt  # noqa: E402

PAPER = Path(__file__).resolve().parent.parent / "docs" / "paper"
END = 1_000_000
FIXED = {10**3: "$10^3$", 10**6: "$10^6$", 10**9: "$10^9$", 10**12: "$10^{12}$"}


def rows(name: str) -> dict[int, int]:
    with open(PAPER / "generated" / name, newline="", encoding="utf-8") as f:
        return {int(next(iter(r.values()))): int(r["two_together"]) for r in csv.DictReader(f)}


def main() -> int:
    counted, fixed = rows("search_price.csv"), rows("search_fixed.csv")
    plt.rcParams.update({"font.family": "STIXGeneral", "mathtext.fontset": "stix", "font.size": 8, "axes.linewidth": .5, "pdf.fonttype": 42})
    fig, ax = plt.subplots(figsize=(3.45, 2.25))
    for hidden, name in FIXED.items():
        y = fixed[hidden]
        ax.plot([1, min(hidden, END)], [y, y], color="#7a8583", lw=1, dashes=(4, 2))
        above = hidden >= END            # below the shortest line, where the counted one does not cross the words
        ax.text(1.2 if above else 14, y + (2 if above else -3), f"one rule, safe up to {name} files", color="#4d5856", fontsize=7, va="bottom" if above else "top")
        if hidden < END:
            ax.plot([hidden], [y], "x", color="#4d5856", ms=4, mew=1)
    at = sorted(n for n in counted if n < END)
    ax.step([*at, END], [*(counted[n] for n in at), counted[at[-1]]], where="post", color="#1f6f6a", lw=1.8)
    ax.text(1500, counted[1111] - 5, "counted, no limit", color="#1f6f6a", fontsize=8, va="top", weight="bold")
    ax.set(xscale="log", xlim=(1, END), ylim=(95, 290), xlabel="number of files compared before the leak was found", ylabel="places needed in the document")
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", color="#e3e7e6", lw=.5)
    ax.set_axisbelow(True)
    ax.tick_params(width=.5, length=2.5)
    ax.minorticks_off()
    fig.tight_layout(pad=.3)
    (PAPER / "figures").mkdir(exist_ok=True)
    fig.savefig(PAPER / "figures" / "price.pdf", metadata={"CreationDate": None, "Creator": None, "Producer": None})
    return 0


if __name__ == "__main__":
    sys.exit(main())
