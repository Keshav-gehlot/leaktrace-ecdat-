"""Personal copies (wording.py, personal.py): does a found copy still lead to somebody when two people mix theirs?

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
from leaktrace.accusation import P_ONE, score, threshold_for  # noqa: E402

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


HOW = {     # what the leaked copy says at each place, from what the two of them received
    "one person, whole copy": lambda a, b, rng: a,
    "one person, retyped with mistakes": lambda a, b, rng: a,
    "one person, half of the text": lambda a, b, rng: a,
    "two people, each place by chance": lambda a, b, rng: [rng.choice(x) for x in zip(a, b)],
    "two people, first half and second half": lambda a, b, rng: a[:len(a) // 2] + b[len(b) // 2:],
    "two people, retyped with mistakes": lambda a, b, rng: [rng.choice(x) for x in zip(a, b)],
}


def one(job) -> tuple[bool, int, float]:
    folder, kind, places, how, seed = job
    rng, all_, parts = random.Random(f"{kind} {places} {how} {seed}"), list(texts(folder, kind)), []
    rng.shuffle(all_)
    while sum(map(count, parts)) < places + 5:         # some are lost where two texts meet
        parts.append(all_.pop())
    skeleton, versions = wording.prepare("\n\n".join(parts).encode(), range(places))
    assert len(versions) == places
    bias = [P_ONE // 2] * len(versions)
    limit = threshold_for(bias, personal.RATE, 2 * personal.RECEIPTS * personal.COPIES)
    drawn = [[rng.randrange(2) for _ in versions] for _ in range(PEOPLE)]
    says = HOW[how](drawn[0], drawn[1], rng)
    copy = wording.assemble(skeleton, [v[b] for v, b in zip(versions, says)]).decode()
    copy = retyped(copy, rng) if "retyped" in how else copy[:len(copy) // 2] if "half of" in how else copy
    found = wording.read(skeleton, versions, copy)
    named = [i for i, d in enumerate(drawn) if score(bias, d, found) > limit]
    guilty = {0, 1} if how.startswith("two") else {0}
    return bool(guilty & set(named)), len(set(named) - guilty), found.count(None) / len(found)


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
    sizes = (64, 100, personal.TWO, 256)
    print("\n| What was leaked | " + " | ".join(f"{n} places" for n in sizes) + " | places not read |\n|---|" + "---|" * (len(sizes) + 1))
    wrong = total = 0
    with ProcessPoolExecutor() as pool:
        for how in HOW:
            line, lost = [], []
            for n in sizes:
                got = list(pool.map(one, [(folder, kind, n, how, s) for s in range(ROUNDS) for kind in [list(KINDS)[s % 3]]], chunksize=5))
                line.append(f"{sum(g[0] for g in got)} of {ROUNDS}")
                wrong, total = wrong + sum(g[1] for g in got), total + ROUNDS * (PEOPLE - (2 if how.startswith("two") else 1))
                lost += [g[2] for g in got]
            print(f"| {how} | " + " | ".join(line) + f" | {100 * sum(lost) / len(lost):.0f}% |", flush=True)
    print(f"\nInnocent people named: {wrong} of {total:,}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
