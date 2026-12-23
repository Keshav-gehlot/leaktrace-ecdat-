"""A second, weaker look for copies that were rewritten in other words. Only the server does it, and only to give a hint.

leakwatch.py compares letters, so somebody who rewrites every sentence gets past it. Names, numbers and
technical words mostly survive a rewrite, and those that stood near each other still do. This module keeps,
for every stretch of a document, which two uncommon words stand near each other, and asks how many of a
suspect's pairs one stretch has.

What comes out is a "possible rewrite", never a match: two people who write about the same subject share
such pairs too. scripts/reworded_experiment.py measures both, on texts nobody made for LeakTrace.
- English only. Other languages have other common words and were not measured, so nothing is said about them.
- At least WINDOW / 2 uncommon words, about 80 words of text. Shorter texts say too little.
- Pairs of plain words could be guessed from a hash, so they are hashed with a key that stays on the server,
  and devices never get them.
- Only for files somebody hands in and for public pages. A hint this weak is no reason to log anything about a
  person's own device, mail or Drive.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import sys
import unicodedata
from array import array
from collections.abc import Iterable

from .extract import text_of

NEAR = 4            # a word is paired with this many uncommon words after it
WINDOW = 80         # uncommon words that are judged together, about 160 words of text
STEP = 40           # stretches of a document and of a suspect start this many words apart
THRESHOLD = 0.25    # share of a stretch's pairs that one stretch of the document must have
ENGLISH = 0.25      # share of common English words from which a stretch counts as English
MAX_WORDS = 400_000

# The 150 most frequent words of the Brown corpus: they stand near each other in every English text.
COMMON = frozenset("""the of and to a in that is was he for it with as his on be s i at by this had not are but from or have
they an you which one were all her she we there would their him been has when who will t more no if out so up what said can its
about than into them only other time new some could these two may first then do man any like my now over such our me even most
made after also did many before must well af back through years where much your way down state should because long each just
people how world those mr too year little good make very men still see work own day here get old life both between being under
three never know another same last while off us might""".split())


def _stretches(text: str) -> Iterable[list[str]]:
    """The uncommon words of a text, stretch by stretch, without those stretches that are in another language."""
    all_words = re.findall(r"\w+", unicodedata.normalize("NFKC", text).casefold())[:MAX_WORDS]
    at = [i for i, w in enumerate(all_words) if w not in COMMON]
    for i in range(0, max(1, len(at) - WINDOW + STEP), STEP):
        part = at[i:i + WINDOW]
        if len(part) >= WINDOW // 2 and len(part) <= (1 - ENGLISH) * (part[-1] - part[0] + 1):
            yield [all_words[k] for k in part]


def _pairs(words: list[str], key: bytes) -> set[int]:
    near = {(a, b) if a < b else (b, a) for i, a in enumerate(words) for b in words[i + 1:i + 1 + NEAR] if a != b}
    return {int.from_bytes(hashlib.blake2b(f"{a}\0{b}".encode(), digest_size=8, key=key).digest(), "big") for a, b in near}


def prints(text: str, key: bytes) -> bytes:
    """What the server keeps of a document: how many stretches, how many pairs each has, then all pairs."""
    parts = [sorted(p) for part in _stretches(text) if (p := _pairs(part, key))]
    return _bytes(array("Q", [len(parts), *map(len, parts), *itertools.chain.from_iterable(parts)])) if parts else b""


def _bytes(numbers: array) -> bytes:
    if sys.byteorder == "big":
        numbers = numbers[:]
        numbers.byteswap()
    return numbers.tobytes()


def _numbers(kept: bytes) -> array:
    numbers = array("Q")
    numbers.frombytes(kept)
    if sys.byteorder == "big":
        numbers.byteswap()
    return numbers


class Index:
    """The kept pairs of all documents, about 30 bytes for each word."""

    def __init__(self, kept: dict[str, bytes], key: bytes) -> None:
        self.key = key
        self.docs = {doc_id: _numbers(blob) for doc_id, blob in kept.items() if blob}

    def closest(self, suspect: str) -> dict[str, float]:
        """For each document, the largest share of one stretch of the suspect that one of its stretches has."""
        parts = [p for part in _stretches(suspect) if (p := _pairs(part, self.key))]
        every: set[int] = set().union(*parts)
        out: dict[str, float] = {}
        for doc_id, numbers in self.docs.items():
            at, best = 1 + numbers[0], 0.0
            shared = every.intersection(numbers[at:])
            if parts and len(shared) >= THRESHOLD * min(map(len, parts)):          # otherwise no stretch can reach it
                mine = [p & shared for p in parts]
                for n in numbers[1:at]:
                    if stretch := shared.intersection(numbers[at:at + n]):
                        best = max(best, *(len(m & stretch) / len(p) for m, p in zip(mine, parts, strict=True)))
                    at += n
            if best:
                out[doc_id] = best
        return out

    def possible(self, suspect: str) -> list[tuple[str, float]]:
        """Documents this text may be a rewrite of, closest first."""
        return sorted(((d, s) for d, s in self.closest(suspect).items() if s >= THRESHOLD), key=lambda x: -x[1])


def key(c) -> bytes:
    return hashlib.blake2b(b"leaktrace/reworded/v1", key=c.master_key, digest_size=32).digest()


def index(c) -> Index | None:
    """The index of a server's documents; those from before this module existed are read once from their kept file.
    None without a master key: nothing secret to hash with, and no kept files."""
    if not c.master_key:
        return None
    docs = {d for (d,) in c.db.q("SELECT doc_id FROM documents")}
    if c.rewrites is None or c.rewrites[0] != docs:
        kept = {d: bytes(p) for d, p in c.db.q("SELECT doc_id, prints FROM rewrites")}
        for doc_id in docs - kept.keys():
            try:
                kept[doc_id] = prints(text_of(c.kept_file(doc_id)[1]), key(c))
            except (ValueError, KeyError):          # no text in it
                kept[doc_id] = b""
            c.db.q("INSERT INTO rewrites(doc_id, prints) VALUES (?,?) ON CONFLICT DO NOTHING", (doc_id, kept[doc_id]))
        c.rewrites = docs, Index(kept, key(c))
    return c.rewrites[1]
