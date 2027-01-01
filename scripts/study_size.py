"""How many documents, people or calls a test needs before its result says something (the tables in docs/METHODOLOGY.md).

    python scripts/study_size.py

Exact binomial calculations; nothing is simulated or measured here.
"""
from math import ceil, comb, log


def tail(n: int, k: int, p: float) -> float:
    """Chance of k or more out of n"""
    return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def none_seen(rate: float) -> int:
    """Independent cases without a single error after which the true rate is below `rate` (one-sided, 95% sure)"""
    return ceil(log(.05) / log(1 - rate))


def lowest(hits: int, of: int) -> float:
    """The true rate is at least this (Clopper and Pearson, lower end of the two-sided 95% interval)"""
    low, high = 0., hits / of
    for _ in range(50):
        mid = (low + high) / 2
        low, high = (low, mid) if tail(of, hits, mid) > .025 else (mid, high)
    return low


def noticed(n: int, share: float) -> float:
    """Chance that the exact McNemar test (two-sided, 5%) tells two tools apart if they differ on n items and the better one is right on `share` of these"""
    k = next((k for k in range(n // 2 + 1, n + 1) if 2 * tail(n, k, .5) <= .05), n + 1)
    return tail(n, k, share) + 1 - tail(n, n - k + 1, share)


def differing(share: float) -> int:
    """Items on which two tools have to differ so that the test notices it with a chance of 80% or more, for this and every larger number"""
    return max(n for n in range(1, 400) if noticed(n, share) < .8) + 1


def main() -> None:
    print("| To show that wrong names are rarer than | independent documents without one |\n|---|---|")
    for one_in in (20, 100, 1_000, 1_000_000):
        print(f"| 1 in {one_in:,} | {none_seen(1 / one_in):,} |")
    print("\n| Documents | leakers found in all: the true rate is at least | in all but one |\n|---|---|---|")
    for n in (5, 10, 12, 20, 30, 60):
        print(f"| {n} | {100 * lowest(n, n):.0f}% | {100 * lowest(n - 1, n):.0f}% |")
    print("\n| The better tool is right on this share of the items where the two differ | items where they have to differ |\n|---|---|")
    for share in (.6, .7, .8, .9):
        print(f"| {100 * share:.0f}% | {differing(share)} |")


if __name__ == "__main__":
    main()
