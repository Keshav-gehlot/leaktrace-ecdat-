"""Two weak points of a counted search, and what helps. [SYNTHETIC]: simulated people and files.

    python scripts/beside_experiment.py [documents]      print the tables
    python scripts/beside_experiment.py --write          1,000 documents, into docs/paper/generated/ (then run scripts/paper_stats.py)

1. Fair baselines. How often is an innocent person named if every file is judged alike, if the rule is corrected for a planned number of
   files, and if the counted rule is used but the accuser says that every match was the first try? Calculated.
2. An innocent person beside a helper. The proven limit `wrong_report` is about reports in which nobody's copy was used. Here the accuser
   works with one recipient, knows that copy, and changes just enough places that this recipient is no longer named alone. How often does a
   report then name two people, one of them innocent? Calculated, and simulated with the program's own rule and comparison.
3. The stricter rule: everybody in a report must explain places that the others in it cannot. proofs/Named.v proves that with the same
   numbers nobody innocent is named in more than 1 of 1,000 documents, beside a leaker or not. The program uses it since 26 Dec 2026
   (accusation.explained); part 2 shows the rule from before that date.
   What it costs: how often two or three people who mix their copies are still found.
"""
from __future__ import annotations

import csv
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from fractions import Fraction
from functools import cache
from itertools import combinations
from math import comb, exp, expm1, log1p
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from leaktrace import personal
from leaktrace.accusation import by_chance, passes, together

PEOPLE, LENGTHS, MARKS, PLANNED, DOCUMENTS = 100, (83, 160, 300), (1, 10, 100, 1000), 100, 1000
RATE = Fraction(1, 1000)


def changes(rule, places: int, look: int) -> int:
    """The fewest changed places with which the owner of the copy is no longer named alone."""
    bits = [0] * places
    return next(d for d in range(places + 1) if not passes(rule, 0, bits, [1] * d + [0] * (places - d), look))


def calculated(places: int) -> dict[int, float]:
    """After so many files: the chance that a report about two named somebody innocent beside the helper.

    An innocent person's copy stays the same for every file. So for each number of places that it has alike with the helper's copy: the
    chance that no file catches it, then the average over that number. The changed places are drawn anew for each file."""
    rule, out, known = personal.rule(b"d", places), {}, {}
    free = [0.0] * (places + 1)                     # log of the chance that nothing happened yet, for each number of places alike
    for look in range(1, max(MARKS) + 1):
        odds = (rule.at(look)[1:] or rule.odds)[0]
        if odds not in known:
            d, known[odds] = changes(rule, places, look), []
            for alike in range(places + 1):
                most = max((s for s in range(alike + 1) if not by_chance(alike, s, odds)), default=-1)
                caught = sum(comb(alike, s) * comb(places - alike, d - s) for s in range(min(most, d) + 1) if d - s <= places - alike)
                known[odds].append(log1p(-min(caught / comb(places, d), 1 - 1e-15)))
        free = [a + b for a, b in zip(free, known[odds])]
        if look in MARKS:
            out[look] = 1 - sum(comb(places, a) / 2 ** places * exp(f) for a, f in enumerate(free)) ** (PEOPLE - 1)
    return out


def explains(own: int, others: list[int], found: int, places: int, odds: int) -> bool:
    """The stricter rule for one person in a report. At the places where all the others received the same and the file says something else,
    this person has to fit better than chance explains. For somebody innocent these places are fair coins, whatever the accuser knows
    about the others (proofs/Named.v, unexplained and nobody_named)."""
    alike = (1 << places) - 1
    for o in others[1:]:
        alike &= ~(others[0] ^ o)
    left = alike & (others[0] ^ found)
    return not by_chance(left.bit_count(), (left & (own ^ found)).bit_count(), odds)


MIXES = {       # what the leaked copy says at a place, from what each of the leakers received
    "each place by chance": lambda got, i, n, rng: rng.choice(got),
    "what the fewest received": lambda got, i, n, rng: min(got, key=got.count) if len(got) > 2 else rng.choice(got),
    "a part from each": lambda got, i, n, rng: got[i * len(got) // n],
    "nearly all from one": lambda got, i, n, rng: got[0] if rng.random() < .9 else rng.choice(got[1:]),
}
CLEVER = "the cleverest way we know"
WAYS = (*MIXES, CLEVER)


def clever(drawn: list[int], places: int, rule) -> int:
    """The leaked copy of people who know all their copies and the rule. Two: just so many places from the second that the first is no longer
    named alone. Three: one of them explains only 35 places, which is not enough for all three together, and as slips too many for the other
    two; these two share the rest so that neither is named alone."""
    if len(drawn) == 2:
        a, b = drawn
        differ = [i for i in range(places) if (a ^ b) >> i & 1]
        return a ^ sum(1 << i for i in differ[:changes(rule, places, 1)])
    only = [[i for i in range(places) if (drawn[x] ^ drawn[x - 1]) >> i & 1 and (drawn[x] ^ drawn[x - 2]) >> i & 1] for x in range(3)]
    c, b, a = sorted(range(3), key=lambda x: len(only[x]))
    own = {a: (len(only[a]) + len(only[b])) // 2, b: len(only[b]), c: 35}
    most = drawn[0] & drawn[1] | drawn[0] & drawn[2] | drawn[1] & drawn[2]
    return most ^ sum(1 << i for x in range(3) for i in only[x][:own[x]])


def still_found(job) -> bool:
    """Is one of the leakers named alone, or some of them together under the stricter rule? First file."""
    people, places, mix, errors, seed = job
    rng, rule, found = random.Random(f"found {job}"), personal.rule(b"d", places), 0
    drawn = [rng.getrandbits(places) for _ in range(people)]
    whole = clever(drawn, places, rule) if mix == CLEVER else 0
    for i in range(places):
        found |= ((whole >> i & 1 if mix == CLEVER else MIXES[mix]([d >> i & 1 for d in drawn], i, places, rng)) ^ (rng.random() < errors)) << i
    if any(places - 2 * (d ^ found).bit_count() > rule.threshold // (1 << 32) for d in drawn):
        return True
    return any(all(explains(d, [o for o in group if o is not d], found, places, personal.EARLY[1][size - 1]) for d in group)
               for size in range(2, people + 1) for group in combinations(drawn, size))


def as_int(bits) -> int:
    return sum(b << i for i, b in enumerate(bits))


def simulated(job) -> tuple[int, int]:
    """In the first ten files: (did the rule from before 26 Dec 2026 report an innocent person beside the helper, does the program's rule name one)"""
    places, seed = job
    rng, rule = random.Random(f"beside {places} {seed}"), personal.rule(b"d", places)
    two = replace(rule, odds=rule.odds[:1], later=rule.later[:2])          # pairs only: trying all threes takes a hundred times as long
    drawn = {i: [rng.randrange(2) for _ in range(places)] for i in range(PEOPLE)}
    whole = {i: as_int(bits) for i, bits in drawn.items()}
    for look in range(1, 11):
        found = list(drawn[0])
        for i in rng.sample(range(places), changes(rule, places, look)):
            found[i] ^= 1
        assert not passes(rule, 0, drawn[0], found, look)       # somebody innocent alone is left out: at most once in 40,000 files
        f, odds, fits = as_int(found), (two.at(look)[1:] or two.odds)[0], []
        for a, b in combinations(range(PEOPLE), 2):
            alike = ~(whole[a] ^ whole[b]) & (1 << places) - 1
            k, slips = alike.bit_count(), (alike & (whole[a] ^ f)).bit_count()
            if not by_chance(k, slips, odds):
                fits.append((slips, slips - k, a, b))
        if fits and max(min(fits)[2:]):                 # the game ends here: no draw of this document is compared again
            now = together(two, drawn, found, look)
            return 1, int(bool(now and any(now[0])))
    return 0, 0


def baselines(places: int = 100) -> list[list]:
    """The chance that anybody innocent is named alone, when nobody leaked and every file says something by chance at every place."""
    rule = personal.rule(b"d", places)
    upto = [0]
    for s in range(places + 1):
        upto.append(upto[-1] + comb(places, s))
    most = lambda odds: max((s for s in range(places + 1) if odds * upto[s + 1] <= 2 ** places), default=-1)
    chance = lambda slips: upto[slips + 1] / 2 ** places
    ever = lambda p, files: -expm1(files * PEOPLE * log1p(-p))
    alike, planned = chance(most(PEOPLE * 1000)), chance(most(int(PEOPLE * PLANNED / RATE)))
    first = chance((places - rule.threshold // (1 << 32) - 1) // 2)
    counted, rows = 0.0, []
    for n in range(1, max(MARKS) * 100 + 1):
        strict = rule.at(n)
        counted += PEOPLE * log1p(-(chance(_most(places, strict[0])) if strict else first))
        if n in (*MARKS, max(MARKS) * 100):
            rows.append([n, *(f"{100 * x:.3g}" for x in (ever(alike, n), ever(planned, n), ever(first, n), -expm1(counted)))])
    return rows


@cache
def _most(places: int, odds: int) -> int:
    return max((s for s in range(places + 1) if not by_chance(places, s, odds)), default=-1)


def table(name: str, head: list[str], rows: list[list], write: bool) -> str:
    if write:
        with open(ROOT / "docs" / "paper" / "generated" / name, "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([head, *rows])
    return "\n".join("| " + " | ".join(map(str, r)) + " |" for r in ([h.replace("_", " ") for h in head], ["---"] * len(head), *rows))


def main() -> int:
    write, rounds = "--write" in sys.argv, int(next((a for a in sys.argv[1:] if a.isdigit()), DOCUMENTS))
    rows = []
    with ProcessPoolExecutor(4) as pool:
        chances = list(pool.map(calculated, LENGTHS))
        for places, chance in zip(LENGTHS, chances):
            got = list(pool.map(simulated, [(places, s) for s in range(rounds)], chunksize=10))
            rows.append([places, *(f"{100 * chance[n]:.1f}" for n in MARKS), rounds, sum(g[0] for g in got), sum(g[1] for g in got)])
        price, rounds_ = [], 1000
        for people, sizes in ((2, (83, 100, 111, 160, 300)), (3, (204, 300, 350, 379, 500))):
            for places in sizes:
                worst = [min(sum(pool.map(still_found, [(people, places, m, e, s) for s in range(rounds_)], chunksize=50)) for m in WAYS) for e in (0, .1)]
                price.append([people, places, rounds_, *worst])
    text = f"""# [SYNTHETIC] Fair baselines, and an innocent person beside a helper

Generated by `scripts/beside_experiment.py --write`. {PEOPLE} simulated people for each document.

## Does counting add anything to a corrected rule?
Calculated, not simulated. 100 places, nobody leaked. Per cent of documents in which an innocent person is named alone after so many files.
*Alike*: at most one wrong name in 1,000 files. *Planned*: corrected for {PLANNED} files (Bonferroni), at most 1 in 1,000 documents if it stays at {PLANNED}.
*Said to be first*: the limits of the counted rule, but the accuser hides every try and shows the match as number 1. *Counted*: the same limits with the true number.

{table("beside_baselines.csv", ["files", "alike", "planned", "said_to_be_first", "counted"], baselines(), write)}

## An innocent person beside a helper
One recipient works with the accuser. Per cent of documents in which a report about two people names an innocent one, after 1, 10, 100 and 1,000 files
(calculated for the rule the program had until 26 December 2026), then how many of the simulated documents did so within ten files, and in how many of those the program's rule of today names an innocent person.

{table("beside_helper.csv", ["places", "after_1", "after_10", "after_100", "after_1000", "documents", "simulated_within_10", "stricter_rule"], rows, write)}

The stricter rule is proven for every way to choose the files (`proofs/Named.v`, `nobody_named`); this simulation tries only one way. The program uses it since 26 December 2026.

## What the stricter rule costs
How often leakers who mix their copies are still found with the first file, in the worst of {len(WAYS)} ways to mix that were tried ({", ".join(WAYS)}); then the same with one place in ten changed.

{table("beside_price.csv", ["leakers", "places", "documents", "found_worst", "found_worst_with_errors"], price, write)}
"""
    if write:
        (ROOT / "docs" / "paper" / "generated" / "beside_synthetic.md").write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
