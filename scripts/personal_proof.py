"""The proof behind personal copies (proofs/, docs/PERSONAL_COPIES_PROOF.md), checked in three ways that do not rest on each other.

    python scripts/personal_proof.py             all three; the first needs the Coq proof checker (Ubuntu: apt install coq)
    python scripts/personal_proof.py --write     writes proofs/Limits.v anew from the program's own functions

1. Coq reads proofs/*.v and accepts them without an axiom.
2. The numbers in the document are computed again here from the definitions alone, without the program's functions.
3. [SYNTHETIC] Simulated people mix their copies in many ways, and the counts are compared with what the proof promises.
"""
from __future__ import annotations

import random
import shutil
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction
from functools import cache
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from leaktrace import personal as p  # noqa: E402
from leaktrace.accusation import FIRST, P_ONE, SCALE, by_chance, most_slips, score, stage, together, whole_bound  # noqa: E402

ONE = p.EARLY[1][0]


def limits_v() -> str:
    def limits(witnesses: int) -> str:
        return "; ".join(str(p.rule(b"d", n * witnesses, witnesses).threshold // SCALE) for n in range(p.LEAST, p.MOST // witnesses + 1))
    (_, o2, o3), (l1, l2, l3) = p.EARLY[1], p.LATER[1]
    return f"""(* Written by scripts/personal_proof.py --write from the program's own rule (personal.rule). Do not edit. *)
From Coq Require Import ZArith List.
Import ListNotations.
Open Scope Z_scope.

(* The limit for one person, for 32, 33, 34, ... places: one witness draws, then three, then five (places for each witness). *)
Definition limits1 : list Z := [{limits(1)}].
Definition limits3 : list Z := [{limits(3)}].
Definition limits5 : list Z := [{limits(5)}].

(* One group of two, and one of three, in so many may pass by chance. *)
Definition odds2 : Z := {o2}.
Definition odds3 : Z := {o3}.

(* After the first {FIRST} files: 1, 2 or 3 people in so many may pass by chance, and 16 times as many with each further block of files. *)
Definition later1 : Z := {l1}.
Definition later2 : Z := {l2}.
Definition later3 : Z := {l3}.
"""


# --- 2: from the definitions alone ---
def least_limit(n: int, one_in: int) -> int:
    """The smallest limit that n fair +1/-1 values, or one fewer, exceed at most once in ``one_in``."""
    over = lambda k, z: sum(comb(k, up) for up in range(k + 1) if 2 * up - k > z)
    return next(z for z in range(1, n + 1) if all(one_in * over(k, z) <= 2 ** k for k in (n, n - 1)))


def missed(n: int, people: int, enough: int) -> float:
    """The chance that ``people`` receive the same wording at fewer than ``enough`` of n places."""
    same, ways = 2, 2 ** people
    return sum(comb(n, k) * same ** k * (ways - same) ** (n - k) for k in range(enough)) / ways ** n


SIZES = [2 * p.RECEIPTS * comb(p.RECEIPTS - 1, g - 1) for g in (1, 2, 3)]       # everybody alone, beside each other one, beside each other two; 2 for the yes or no of their program


def slips_alone(n: int, z: int) -> int:
    """The most places at which somebody may differ from the file and still be named alone."""
    return (n - z - 1) // 2


def pair_missed(n: int, slips: int, enough: int) -> float:
    """The chance that two people who mix their copies in the cleverest way are not found: neither alone, nor together.

    They received different wordings at D places, D binomial(n, 1/2). Each of these is a mismatch for one of the two and explained by the
    other. Neither is named alone if both have more than ``slips`` mismatches; the pair is not named if one of them explains fewer than
    ``enough``. So they get away exactly if slips + 1 < enough and D is at least 2 * (slips + 1)."""
    return 0.0 if slips + 1 >= enough else sum(comb(n, k) for k in range(2 * (slips + 1), n + 1)) / 2 ** n


def numbers() -> None:
    one, groups = ONE, dict(zip((2, 3), p.EARLY[1][1:]))
    sizes = SIZES
    first, later = (sum(Fraction(files * s, o) for s, o in zip(sizes, odds)) for files, odds in ((10, p.EARLY[1]), (Fraction(800, 3), p.LATER[1])))
    print(f"wrong reports: {float(1000 * first):.3f} in 1,000 documents from the first ten files, {float(1000 * later):.3f} from all later ones together")
    assert first + later <= Fraction(1, 1000) and whole_bound(p.rule(b"d", 2000), p.RECEIPTS) <= p.RATE
    enough = {g: next(k for k in range(100) if 2 ** k >= o) for g, o in groups.items()}
    print(f"one group of two in {groups[2]:,}, one of three in {groups[3]:,}; places that everybody has to explain if nothing was changed: {enough[2]} and {enough[3]}")
    first = lambda test: next(n for n in range(32, 400) if test(n))
    _, pair, two, three = places_needed(p.EARLY[1], lambda n: least_limit(n, one))
    assert (pair, two, three) == (p.PAIR, p.TWO, p.THREE) and two == first(lambda n: n > 100 and missed(n, 2, least_limit(n, one) + 1) <= .005)
    print(f"places from which people who mix whole copies are always found: two {p.PAIR}, three {p.THREE}; one of the two alone in 995 of 1,000 cases: {p.TWO}")
    print("\n| Places | about so many words | Limit | One person: changed places allowed | Two people: one of them alone | alone or as a pair | Three people |\n|---|---|---|---|---|---|---|")
    for n in (32, 50, 83, 100, p.PAIR, 160, 300, p.THREE, 500):
        z = least_limit(n, one)
        assert z == p.rule(b"d", n).threshold // SCALE
        share = lambda x: "always but for 1 in a million" if x < 1e-6 else f"{100 * (1 - x):.1f}%"
        print(f"| {n} | {round(n / 17.6 * 10) * 100:,} | {z} | {slips_alone(n, z)} | {share(missed(n, 2, z + 1))} | {'always' if n >= p.PAIR else share(pair_missed(n, slips_alone(n, z), enough[2]))} | {'always' if n >= p.THREE else 'not promised'} |")
    print("\nThe price of searching: places from which one person is found, two or three who mix whole copies are always found, and one of two alone in 995 of 1,000 cases, by the number of the comparison.")
    print("| File number | One person, nothing changed | Two people: together | one of them alone | Three people |\n|---|---|---|---|---|")
    for look, *places in prices():
        print(f"| {look:,} | {' | '.join(map(str, places))} |")
    print("\nWithout a count: one rule for every file, strict enough for so many comparisons that nobody can see.")
    print("| Hidden files | One person, nothing changed | Two people: together | one of them alone | Three people |\n|---|---|---|---|---|")
    for hidden, *places in fixed_rules():
        print(f"| {hidden:,} | {' | '.join(map(str, places))} |")


def places_needed(odds, limit=None) -> tuple[int, int, int, int]:
    """Places from which one person with an unchanged copy is found, two and three who mix whole copies always, and one of the two alone in 995 of
    1,000 cases, if one, two and three people in ``odds`` may pass by chance. Order: one, two, one of two alone, three.
    ``limit``: the rule for the first ten files, a limit on the score instead of a count.

    Why "always" (proofs/Found.v). Somebody who is not named alone differs from the file at more than ``slips`` places. Two people: each of
    these places is explained by the other one, and ``clean`` of them are enough. Three people: if each explains ``clean`` places that the
    others cannot, all three are named. If one explains fewer, these are the only slips of the other two, who are named together as soon as
    so few slips are no accident among the places at which each of them differs."""
    o1, o2, o3 = odds
    clean = {g: next(k for k in range(400) if 2 ** k >= o) for g, o in ((1, o1), (2, o2), (3, o3))}
    beside = next(k for k in range(3000) if most_slips(k, o2) >= clean[3] - 1)
    slips = cache(lambda n: slips_alone(n, limit(n)) if limit else most_slips(n, o1))
    at = lambda test: next(n for n in range(5, 3000) if test(n))
    from_ = lambda need: at(lambda n: slips(n) >= need - 1 and slips(n + 1) >= need - 1)
    return (max(p.LEAST, clean[1]), from_(clean[2]), at(lambda n: n > 100 and missed(n, 2, n - 2 * slips(n)) <= .005), from_(max(beside, clean[3])))


def prices():
    """(number of the comparison, places from which one person, two together, one of two alone and three are found)"""
    for look in (1, 11, 111, 1111, 11111, 111111):
        assert stage(look) == (None if look == 1 else len(str(look)) - 2)
        strict = p.LATER[1] if look > 10 else p.EARLY[1]
        yield look, *places_needed([o * 16 ** (stage(look) or 0) for o in strict], (lambda n: least_limit(n, strict[0])) if look == 1 else None)


HIDDEN = (10, 10 ** 3, 10 ** 6, 10 ** 9, 10 ** 12, 2 ** 64)


def fixed_rules():
    """(comparisons nobody can see, places as in ``prices``): one rule for every file, strict enough for so many of them. It may name an innocent
    person as rarely as the counted rule, in 1 of 1,000 documents, and shares that among one, two and three people as the first ten files do."""
    sizes = SIZES
    first = sum(Fraction(10 * s, o) for s, o in zip(sizes, p.EARLY[1]))
    for hidden in HIDDEN:
        odds = [-(-o * hidden * first * 1000 // 10) for o in p.EARLY[1]]
        assert sum(Fraction(hidden * s, o) for s, o in zip(sizes, odds)) <= Fraction(1, 1000)
        yield hidden, *places_needed(odds)


# --- 3: simulated people ---
def pick(how: str, got: list[int], rng, i: int, n: int) -> int:
    ones = sum(got)
    if ones in (0, len(got)):
        return ones // len(got)
    return {"by chance": lambda: rng.choice(got), "what most received": lambda: int(2 * ones > len(got)) if 2 * ones != len(got) else got[0],
            "what the fewest received": lambda: int(2 * ones < len(got)) if 2 * ones != len(got) else got[1],
            "a part from each": lambda: got[i * len(got) // n], "mostly from one": lambda: got[0] if rng.random() < .8 else got[1],
            "always the second wording": lambda: 1}[how]()


RULE = {n: p.rule(b"d", n) for n in (p.PAIR, p.TWO, p.THREE)}
HOW = ("by chance", "what most received", "what the fewest received", "a part from each", "mostly from one", "always the second wording")


def leak(job) -> tuple[str, bool, bool, int]:
    """(who was reported: "alone", "group" or "", a report without any of those who mixed, somebody else in the group)"""
    n, people, how, swapped, seed = job
    rng = random.Random(str(job))
    draws = [[rng.getrandbits(1) for _ in range(n)] for _ in range(p.RECEIPTS)]
    found = [pick(how, [d[i] for d in draws[:people]], rng, i, n) for i in range(n)]
    for i in rng.sample(range(n), round(n * swapped)):
        found[i] ^= 1
    bias = (P_ONE // 2,) * n
    rule = RULE[n]
    named = [k for k, d in enumerate(draws) if score(bias, d, found) > rule.threshold]
    if named:
        return "alone", min(named) >= people, max(named) >= people
    got = together(rule, dict(enumerate(draws)), found)
    return ("group", min(got[0]) >= people, max(got[0]) >= people) if got else ("", False, False)


def simulate(rounds: int) -> None:
    print(f"\n[SYNTHETIC] {p.RECEIPTS} simulated people for each document, {rounds} documents for each line")
    print("| People who mix | Places | How | Named alone | Reported as a group | Not found | Group also holds somebody else |\n|---|---|---|---|---|---|---|")
    wrong = total = 0
    with ProcessPoolExecutor(3) as pool:
        for people, n in ((2, p.PAIR), (2, p.TWO), (3, p.THREE)):
            ways = HOW if people > 2 else [h for h in HOW if "received" not in h]
            for how, swapped in [(h, 0) for h in ways] + [("by chance", .05), ("by chance", .1)]:
                got = list(pool.map(leak, [(n, people, how, swapped, s) for s in range(rounds)], chunksize=5))
                wrong, total = wrong + sum(g[1] for g in got), total + rounds
                count = lambda what: sum(g[0] == what for g in got)
                print(f"| {people} | {n} | {how}{f', and {swapped:.0%} of all places swapped' if swapped else ''} | {count('alone')} | {count('group')} | {count('')} | {sum(g[2] for g in got)} |", flush=True)
    print(f"\nReports in which nobody's copy was really used: {wrong} of {total:,} documents. The proof says at most 1 in 1,000.")


def coq() -> None:
    here = ROOT / "proofs"
    if not shutil.which("coqc"):
        print("Coq is not installed here, so the machine-checked part was not checked.")
        return
    closed = 0
    for f in ("PersonalCopies.v", "Limits.v", "Numbers.v", "Named.v", "Found.v"):
        r = subprocess.run(["coqc", "-q", f], cwd=here, capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"{f} was not accepted (exit {r.returncode}):\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
        closed += r.stdout.split("\n").count("Closed under the global context")
    if closed != 9:
        sys.exit(f"something rests on an unproven step:\n{r.stdout}")
    print("Coq accepted the proofs, and none of the nine statements rests on an axiom or an unproven step.")


def main() -> int:
    if "--write" in sys.argv:
        (ROOT / "proofs" / "Limits.v").write_text(limits_v(), encoding="utf-8", newline="\n")
        return 0
    if (ROOT / "proofs" / "Limits.v").read_text(encoding="utf-8") != limits_v():
        sys.exit("proofs/Limits.v is not what the program uses; run with --write and check the proof again")
    if "--no-coq" not in sys.argv:
        coq()
    numbers()
    simulate(int(next((a for a in sys.argv[1:] if a.isdigit()), 200)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
