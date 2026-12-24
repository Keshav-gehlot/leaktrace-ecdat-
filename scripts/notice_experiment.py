"""Measures the proof that goes with a request to remove a page (src/leaktrace/notice.py). About a minute, no network.

    python scripts/notice_experiment.py

Texts: the help topics that come with Python (real English, public), so everybody can repeat it. Changes to the copies are
simulated. Three questions: how large is a proof, how much may a copy be changed, and could somebody who registers other texts,
or very many of them, claim a page they had nothing to do with?
"""

from __future__ import annotations

import json
import random
import statistics
import sys
import time
from pathlib import Path
from pydoc_data.topics import topics

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace import takedown  # noqa: E402
from leaktrace.leakwatch import PASSAGE, QUOTED, _in_order, fingerprint  # noqa: E402
from leaktrace.notice import LARGEST, leaf, passage  # noqa: E402
from leaktrace.merkle import DEFAULT_HASHER, verify_multiproof  # noqa: E402

KEY = b"k" * 48
TEXTS = {name: text for name, text in sorted(topics.items()) if len(_in_order(text)) >= PASSAGE}


def size(text: str, page: str) -> tuple[int, int, float]:
    """Bytes of the opened fingerprints and hashes, as they stand in the file, and how many fingerprints; and the time to make them."""
    prints = fingerprint(text)
    start = time.perf_counter()
    tree, where = takedown._tree(KEY, prints)
    _, found = passage(page, prints)
    rows = sorted((where[p][0], p, where[p][1]) for p in found)
    path = tree.multiproof([i for i, _, _ in rows])
    took = time.perf_counter() - start
    assert verify_multiproof({i: DEFAULT_HASHER(b"\0" + leaf(p, s)) for i, p, s in rows}, tree.size, path, tree.root())
    return len(json.dumps([[i, f"{p:016x}", s.hex()] for i, p, s in rows])) + len(json.dumps([h.hex() for h in path])), len(rows), took


def changed(text: str, rate: float, rng: random.Random) -> str:
    """Every word is replaced with this probability."""
    words = text.split()
    pool = sorted(set(words))
    return " ".join(rng.choice(pool) if rng.random() < rate else w for w in words)


def same_words(a: str, b: str) -> int:
    """The longest run of words that stands in both texts."""
    x, y, best, before = a.split(), b.split(), 0, {}
    at: dict[str, list[int]] = {}
    for j, w in enumerate(y):
        at.setdefault(w, []).append(j)
    for w in x:
        now = {j: before.get(j - 1, 0) + 1 for j in at.get(w, ())}
        best, before = max(best, max(now.values(), default=0)), now
    return best


def main() -> None:
    rng = random.Random(24)
    everything = " ".join(TEXTS.values()).split()
    print(f"{len(TEXTS)} texts with at least {PASSAGE} fingerprints, {len(everything):,} words together\n")

    print("Size of a proof (fingerprints and hashes; signatures come on top)\n| Words in the document | Fingerprints shown | Kilobytes | Seconds to make |\n|---|---|---|---|")
    for n in (500, 2000, 10_000, 50_000):
        text = " ".join(everything[:n])
        b, shown, took = size(text, " ".join(everything[:400]))
        print(f"| {n:,} | {shown} | {b / 1000:.0f} | {took:.2f} |")

    print("\nCopies with changed words: how many still get a proof\n| Words changed | Proof possible |\n|---|---|")
    for rate in (0, .01, .02, .03, .05, .1):
        good = [passage(changed(t, rate, rng), fingerprint(t))[0] >= QUOTED for t in TEXTS.values()]
        print(f"| {rate:.0%} | {sum(good)} of {len(good)} |")

    prints = {n: fingerprint(t) for n, t in TEXTS.items()}
    shares = [(passage(TEXTS[page], prints[doc])[0], doc, page) for doc in TEXTS for page in TEXTS if doc != page]
    over = [x for x in shares if x[0] >= QUOTED]
    print(f"\nOther texts: {len(shares):,} pairs of different texts, median agreement {statistics.median(s for s, _, _ in shares):.1%}, {len(over)} pairs reach the {QUOTED:.0%} a proof needs")
    print(f"Each of these pairs has a run of at least {min(same_words(TEXTS[d], TEXTS[p]) for _, d, p in over)} identical words, so they quote each other. "
          f"The highest agreement of the other pairs: {max(s for s, _, _ in shares if s < QUOTED):.0%}")

    print("\nSomebody registers a heap of other people's texts as one document, and claims a page that is not among them\n"
          "| Words registered | Fingerprints | Accepted as one document | Best agreement with a page, median | highest | Pages that reach it |\n|---|---|---|---|---|---|")
    mine = {page for _, doc, page in over} | {doc for _, doc, page in over}          # these share passages, so they are no strangers
    pages = rng.sample([n for n in TEXTS if n not in mine], min(12, len(TEXTS) - len(mine)))
    rest = [n for n in TEXTS if n not in pages]
    library = []
    for path in sorted(Path(json.__file__).parent.parent.glob("*.py")):              # words of a related kind: Python's own code
        library.append(path.read_text(encoding="utf-8", errors="replace"))
    for label, heap in (("help topics", [TEXTS[n] for n in rest]), ("and Python's source", [TEXTS[n] for n in rest] + library)):
        known = set().union(*(fingerprint(t) for t in heap))
        best = [passage(TEXTS[n], known)[0] for n in pages]
        print(f"| {sum(len(t.split()) for t in heap):,} ({label}) | {len(known):,} | {'yes' if len(known) <= LARGEST else 'no'} | {statistics.median(best):.0%} | {max(best):.0%} | {sum(b >= QUOTED for b in best)} of {len(best)} |")


if __name__ == "__main__":
    main()
