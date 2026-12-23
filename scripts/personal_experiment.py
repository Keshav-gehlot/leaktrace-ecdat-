"""Personal copies (wording.py, personal.py): does a found copy still lead to somebody when two or three people mix theirs?

    python scripts/personal_experiment.py FOLDER [--fetch]

Public texts that nobody made for LeakTrace: government papers, scholarly papers and press from the Brown corpus (NLTK). They
are joined until a document has the wanted number of places. [SYNTHETIC] The people, what they drew and what they did
with their copies are simulated: nobody real received or leaked anything, and no reader judged the wordings.
All suggested places are used, although an owner would take some out. Prints the table in docs/PERSONAL_COPIES.md.
"""
from __future__ import annotations

import random
import re
import sys
import urllib.request
import zipfile
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace import personal, wording  # noqa: E402
from leaktrace.accusation import P_ONE, odds_for, parameters, score, threshold_for, together  # noqa: E402

BROWN = "https://raw.githubusercontent.com/nltk/nltk_data/gh-pages/packages/corpora/brown.zip"
KINDS = {"government": "h", "scholarly": "j", "press": "a"}
PEOPLE, ROUNDS = 20, 100


@lru_cache
def texts(folder: Path, kind: str) -> tuple[str, ...]:
    with zipfile.ZipFile(folder / "brown.zip") as z:
        raw = [z.read(n).decode("latin1") for n in sorted(z.namelist()) if re.fullmatch(rf"brown/c{KINDS[kind]}\d\d", n)]
    return tuple(re.sub(r" ([.,;:?!])", r"\1", " ".join(w.rsplit("/", 1)[0] for w in t.split())) for t in raw)


@lru_cache(maxsize=None)
def count(text: str) -> int:
    return len(wording.places(text.encode()))


def retyped(text: str, rng) -> str:
    """One letter in a hundred wrong, no capitals, no paragraphs."""
    out = list(" ".join(text.lower().split()))
    for i in rng.sample(range(len(out)), len(out) // 100):
        out[i] = rng.choice("abcdefghijklmnopqrstuvwxyz") if out[i].isalpha() else out[i]
    return "".join(out)


fewest = lambda said: min(said, key=said.count)
HOW = {     # what the leaked copy says at each place, from what each of them received
    "one person, whole copy": lambda a, b, c, rng: a,
    "one person, retyped with mistakes": lambda a, b, c, rng: a,
    "one person, half of the text": lambda a, b, c, rng: a,
    "one person, one place in five swapped": lambda a, b, c, rng: [1 - x if rng.random() < .2 else x for x in a],
    "two people, each place by chance": lambda a, b, c, rng: [rng.choice(x) for x in zip(a, b)],
    "two people, first half and second half": lambda a, b, c, rng: a[:len(a) // 2] + b[len(b) // 2:],
    "two people, retyped with mistakes": lambda a, b, c, rng: [rng.choice(x) for x in zip(a, b)],
    "three people, each place by chance": lambda a, b, c, rng: [rng.choice(x) for x in zip(a, b, c)],
    "three people, what the fewest received": lambda a, b, c, rng: [fewest(x) for x in zip(a, b, c)],
    "three people, retyped with mistakes": lambda a, b, c, rng: [fewest(x) for x in zip(a, b, c)],
}


def leakers(how: str) -> int:
    return 1 + ["one", "two", "three"].index(how.split()[0])


def one(job) -> tuple[str, bool, int, float]:
    """(how somebody who leaked was reported: "alone", "group" or "", a report without any of them, innocent people named, share not read)"""
    folder, kind, places, how, seed = job
    rng, all_, parts = random.Random(f"{kind} {places} {how} {seed}"), list(texts(folder, kind)), []
    rng.shuffle(all_)
    while sum(map(count, parts)) < places + 5:         # some are lost where two texts meet
        parts.append(all_.pop())
    skeleton, versions = wording.prepare("\n\n".join(parts).encode(), range(places))
    assert len(versions) == places
    bias = [P_ONE // 2] * len(versions)
    limit = threshold_for(bias, personal.RATE / 2, 2 * personal.RECEIPTS * personal.COPIES)
    drawn = [[rng.randrange(2) for _ in versions] for _ in range(PEOPLE)]
    says = HOW[how](*drawn[:3], rng)
    copy = wording.assemble(skeleton, [v[b] for v, b in zip(versions, says)]).decode()
    copy = retyped(copy, rng) if "retyped" in how else copy[:len(copy) // 2] if "half of" in how else copy
    found = wording.read(skeleton, versions, copy)
    guilty, named = set(range(leakers(how))), {i for i, d in enumerate(drawn) if score(bias, d, found) > limit}
    group = None if named else together(parameters(b"d", 1, bias, limit, odds=odds_for(personal.RECEIPTS, personal.COPIES, personal.RATE / 2)), dict(enumerate(drawn)), found)
    named, kind = (set(group[0]), "group") if group else (named, "alone" if named else "")
    return kind if guilty & named else "", bool(named) and not guilty & named, len(named - guilty), found.count(None) / len(found)


def main() -> int:
    folder = Path(sys.argv[1])
    if "--fetch" in sys.argv and not (folder / "brown.zip").exists():
        folder.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(BROWN, timeout=120) as r:
            (folder / "brown.zip").write_bytes(r.read())
    print("| Texts | words | suggested places | places per 1,000 words |\n|---|---|---|---|")
    for kind in KINDS:
        all_ = texts(folder, kind)
        words, n = sum(len(t.split()) for t in all_), sum(map(count, all_))
        print(f"| {kind} | {words:,} | {n:,} | {1000 * n / words:.1f} |")
    sizes = (50, personal.PAIR, personal.TWO, personal.THREE, 300)
    print(f"\nEach number: how often somebody who leaked was reported in {ROUNDS} simulated leaks, and in brackets how many of these reports named a group.")
    print("\n| What was leaked | " + " | ".join(f"{n} places" for n in sizes) + " | places not read |\n|---|" + "---|" * (len(sizes) + 1))
    wrong = beside = total = 0
    with ProcessPoolExecutor(3) as pool:
        for how in HOW:
            line, lost = [], []
            for n in sizes:
                got = list(pool.map(one, [(folder, kind, n, how, s) for s in range(ROUNDS) for kind in [list(KINDS)[s % 3]]], chunksize=5))
                line.append(f"{sum(bool(g[0]) for g in got)} ({sum(g[0] == 'group' for g in got)})")
                wrong, beside, total = wrong + sum(g[1] for g in got), beside + sum(g[2] for g in got), total + ROUNDS
                lost += [g[3] for g in got]
            print(f"| {how} | " + " | ".join(line) + f" | {100 * sum(lost) / len(lost):.0f}% |", flush=True)
    print(f"\nReports in which nobody's copy was really used: {wrong} of {total:,} documents. Innocent people named beside somebody who leaked: {beside}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
