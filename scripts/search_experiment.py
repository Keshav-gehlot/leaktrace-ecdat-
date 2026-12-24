"""What happens when somebody compares very many files with the copies that were given out. [SYNTHETIC]: simulated people and files.

    python scripts/search_experiment.py [documents]

1. Nobody leaked anything. How often is an innocent person named after so many files, if every file is judged by the same rule, and
   if the comparisons are counted (looks.py, accusation.stage)?
2. Somebody wants to frame one certain person. How many files does it take if the answer to each file is a score, and what comes out
   if the answer is a name or "nobody"?
"""
from __future__ import annotations

import random
import sys
from concurrent.futures import ProcessPoolExecutor
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace import personal  # noqa: E402
from leaktrace.accusation import by_chance  # noqa: E402

PEOPLE, PLACES, MARKS = 100, 100, (1, 10, 100, 1000)
PER_FILE = 1_000                # the other rule: at most one wrong name in so many files, for all people together


def most_slips(odds: int) -> int:
    """The largest number of places that may differ, if so few differ by chance at most once in ``odds``."""
    return max((s for s in range(PLACES + 1) if not by_chance(PLACES, s, odds)), default=-1)


def counted(rule, look: int) -> int:
    strict = rule.at(look)
    return most_slips(strict[0]) if strict else (PLACES - rule.threshold // (1 << 32) - 1) // 2


def innocent(seed: int) -> tuple[int, int]:
    """(file at which the fixed rule names somebody first, the same for the counted rule); 0 for never."""
    rng, rule = random.Random(seed), personal.rule(b"d", PLACES)
    people = [rng.getrandbits(PLACES) for _ in range(PEOPLE)]
    fixed, slips = most_slips(PEOPLE * PER_FILE), [counted(rule, n) for n in range(1, MARKS[-1] + 1)]
    first = [0, 0]
    for n in range(1, MARKS[-1] + 1):
        found = rng.getrandbits(PLACES)
        best = min((x ^ found).bit_count() for x in people)
        for i, most in enumerate((fixed, slips[n - 1])):
            if best <= most and not first[i]:
                first[i] = n
    return first[0], first[1]


def framed(seed: int) -> tuple[int, bool, bool]:
    """(files used with a score as the answer, does the made-up file fit the victim, was anybody named by the counted rule in as many tries)"""
    rng, rule = random.Random(f"frame {seed}"), personal.rule(b"d", PLACES)
    people = [rng.getrandbits(PLACES) for _ in range(PEOPLE)]
    score = lambda f: PLACES - 2 * (people[0] ^ f).bit_count()
    made, before, files = 0, score(0), 1
    for i in range(PLACES):             # change one place after the other and keep what brings the score up
        files += 1
        if (now := score(made | 1 << i)) > before:
            made, before = made | 1 << i, now
    slips = [counted(rule, n) for n in range(1, files + 1)]
    named = any((x ^ f).bit_count() <= slips[n] for n in range(files) for f in [rng.getrandbits(PLACES)] for x in people)
    return files, made == people[0], named


def main() -> int:
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    p = sum(comb(PLACES, s) for s in range(most_slips(PEOPLE * PER_FILE) + 1)) / 2 ** PLACES
    with ProcessPoolExecutor(3) as pool:
        first = list(pool.map(innocent, range(rounds), chunksize=10))
        frames = list(pool.map(framed, range(rounds), chunksize=50))
    print(f"[SYNTHETIC] {rounds:,} documents, {PEOPLE} people, {PLACES} places, nobody leaked, every file says something by chance\n")
    print(f"| Files compared | One rule for every file (1 wrong name in {PER_FILE:,} files) | the same, calculated | Counted comparisons | proven for any number |\n|---|---|---|---|---|")
    for m in MARKS:
        a, b = (sum(0 < f[i] <= m for f in first) for i in (0, 1))
        print(f"| {m:,} | {a:,} of {rounds:,} documents name an innocent person | {100 * (1 - (1 - p) ** (m * PEOPLE)):.1f}% | {b} | at most {rounds / 1000:g} |")
    print(f"| 100,000 | not simulated | {100 * (1 - (1 - p) ** (100_000 * PEOPLE)):.1f}% | not simulated | at most {rounds / 1000:g} |")
    print(f"\nFraming one certain person: with a score for every file, {sum(f[1] for f in frames):,} of {rounds:,} made-up files fit them perfectly after {max(f[0] for f in frames)} files. "
          f"With counted comparisons and as many files, somebody innocent was named in {sum(f[2] for f in frames)} of {rounds:,}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
