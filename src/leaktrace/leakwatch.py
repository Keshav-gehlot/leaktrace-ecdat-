"""LeakWatch: find copies of released documents outside the organisation.

Part of LeakTrace, not a separate tool. It answers "is this text a copy of one
of our released documents?" and, when it is, writes the found copy into the
witnessed log *before* anyone runs an accusation, so the organisation cannot
swap in a different copy later. Attribution to a recipient (the Tardos decode)
is a separate step that reads the logged copy.

What it does:
- fingerprint(): character k-grams of normalised text, hashed and winnowed
  (Schleimer, Wilkerson and Aiken, SIGMOD 2003; the MOSS method). Survives
  reformatting, partial copying and light retyping/OCR noise.
- pairs(): for tables, which two values stand in the same row, in any order, so
  a copy with columns moved or removed (two or more left) is still recognised.
- Index: register released documents, match a suspect text by containment
  (share of the suspect's fingerprints, or of its pairs, found in a registered
  document; the larger of the two).
- finding_entry() / record_finding(): domain-separated log entry with the
  copy's hash, where it was found and when.
- webwatch.py reads PUBLIC https pages and files on a schedule and brings them here; this module opens no sockets.

Not covered (see docs/paper/LEGAL_NOTES.md section 2.1): end-to-end encrypted
chats (WhatsApp, Signal) and personal mail cannot be read and must not be
intercepted. A photo of a screen defeats text matching unless OCR recovers the
text. Detection of this kind is standard DLP practice, not a paper claim.
"""

from __future__ import annotations

import csv
import hashlib
import heapq
import itertools
import re
import struct
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field

from .merkle import DEFAULT_HASHER, Hasher, MerkleLog

TAG = b"leaktrace/leakwatch/finding/v1"
K = 10          # characters per k-gram
WINDOW = 4      # winnowing window: any shared run of K + WINDOW - 1 chars is caught
MIN_PRINTS = 8  # suspects shorter than this many fingerprints are not judged
THRESHOLD = 0.5  # containment needed to report a match
PASSAGE = 200      # fingerprints in a row that are judged by themselves, about 90 words
QUOTED = 0.8       # share of a passage that must be in a document
MAX_CELLS = 64     # cells of one row that are paired
MAX_PAIRS = 200_000  # pairs kept for one document
MAX_FIELD = 2048


class LeakWatchError(ValueError):
    pass


def normalise(text: str) -> str:
    """Case-fold, NFKC, keep letters and digits only (spacing and punctuation
    are what reformatting changes, so they carry no evidence)."""
    t = unicodedata.normalize("NFKC", text).casefold()
    return "".join(c for c in t if c.isalnum())


def _in_order(text: str, k: int = K, window: int = WINDOW) -> list[int]:
    """The fingerprints of a text in the order they stand there."""
    s = normalise(text)
    if len(s) < k:
        return []
    hashes = [_hash(s[i:i + k]) for i in range(len(s) - k + 1)]
    if len(hashes) <= window:
        return [min(hashes)]
    # Robust winnowing: keep the minimum of each window, once for as long as it stays the minimum.
    return [h for h, _ in itertools.groupby(min(hashes[i:i + window]) for i in range(len(hashes) - window + 1))]


def fingerprint(text: str, k: int = K, window: int = WINDOW) -> set[int]:
    return set(_in_order(text, k, window))


def _rows(text: str) -> Iterable[list[str]]:
    """Rows of the tables in a text: lines with tabs (extract.py puts one after each cell), or a text
    that is a CSV file as a whole, that is, nearly every line has the same number of fields."""
    if "\t" in text:
        return (line.split("\t") for line in text.splitlines() if "\t" in line)
    for mark in ";|,":
        if text.count(mark) < 3:
            continue
        try:
            rows = [r for r in csv.reader(text.splitlines(), delimiter=mark) if r]
        except csv.Error:
            continue
        widths = [len(r) for r in rows]
        usual = max(set(widths), key=widths.count)
        if usual > 1 and len(rows) > 2 and widths.count(usual) >= 0.8 * len(rows):
            return rows
    return ()


def _value(cell: str) -> str:
    """A cell as it is compared: 1,234.50 and 1234.5 are the same number."""
    digits = re.sub(r"[^\w.,-]|,(?=\d{3}\b)", "", cell)
    return normalise(f"{float(digits):.15g}" if re.fullmatch(r"-?\d{1,15}\.\d{1,15}", digits) else cell)


def _hash(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode(), digest_size=8).digest(), "big")


def pairs(text: str) -> set[int]:
    """Hashes of every two values in the same table row, as negative numbers, so that they can stand
    in one set with the fingerprints. Two short values (yes, 12) say too little and are left out."""
    found = set()
    for row in _rows(text):
        cells = sorted({_value(c) for c in row} - {""})
        if len(cells) > MAX_CELLS:      # the same ones whatever the order of the columns
            cells = sorted(heapq.nsmallest(MAX_CELLS, cells, key=_hash))
        found.update(-1 - _hash(a + "\0" + b) for a, b in itertools.combinations(cells, 2) if len(a) + len(b) >= K)
    return found


@dataclass
class Match:
    doc_id: str
    containment: float
    passage: bool = False     # only a passage of the text is in the document
    reworded: bool = False    # no match at all, only a hint (reworded.py); `containment` is then its share of word pairs
    translated: bool = False  # and it is about a text in another language, from names and numbers


@dataclass
class Index:
    threshold: float = THRESHOLD
    docs: dict[str, set[int]] = field(default_factory=dict)
    _least: dict[str, int] = field(default_factory=dict, repr=False)   # see _pairs_found
    _where: dict[int, list[str]] = field(default_factory=dict, repr=False)   # see match_inside

    def register(self, doc_id: str, text: str) -> None:
        prints = fingerprint(text)
        if len(prints) < MIN_PRINTS:
            raise LeakWatchError("document too short to fingerprint")
        self.docs[doc_id] = prints.union(heapq.nlargest(MAX_PAIRS, pairs(text)))
        self._least.pop(doc_id, None)
        self._where.clear()

    def _pairs_found(self, doc_id: str, suspect: set[int]) -> float:
        """Share of the suspect's pairs that the document has. Of a very large table only the pairs
        with the largest numbers are kept, so only those of the suspect's in that range count."""
        prints = self.docs[doc_id]
        if doc_id not in self._least:
            kept = [p for p in prints if p < 0]
            self._least[doc_id] = min(kept) if len(kept) >= MAX_PAIRS else -(1 << 64)
        comparable = {p for p in suspect if p >= self._least[doc_id]}
        return len(comparable & prints) / len(comparable) if len(comparable) >= MIN_PRINTS else 0.0

    def export(self) -> dict[str, list[int]]:
        """Fingerprints only: devices get these, never the documents' text."""
        return {d: sorted(p) for d, p in self.docs.items()}

    @classmethod
    def load(cls, prints: dict[str, list[int]], threshold: float = THRESHOLD) -> Index:
        return cls(threshold, {d: set(p) for d, p in prints.items()})

    def match(self, suspect: str) -> list[Match]:
        """Registered documents that contain at least `threshold` of the
        suspect's fingerprints or pairs, best first. Empty if the suspect is too short."""
        s, t = fingerprint(suspect), pairs(suspect)
        if len(s) < MIN_PRINTS:
            return []
        hits = [Match(d, max(len(s & p) / len(s), self._pairs_found(d, t))) for d, p in self.docs.items()]
        hits = [m for m in hits if m.containment >= self.threshold]
        return sorted(hits, key=lambda m: m.containment, reverse=True)

    def match_inside(self, page: str) -> list[Match]:
        """As match(), and also documents that only a passage of the page comes from: a web page has menus,
        comments and other articles around a copy, so the copy can be a small share of it. A passage has to
        be close to word for word, because a short one is more easily the same by chance."""
        hits = {m.doc_id: m for m in self.match(page)}
        if not self._where:
            for doc_id, prints in self.docs.items():
                for p in prints:
                    if p >= 0:
                        self._where.setdefault(p, []).append(doc_id)
        at: dict[str, list[int]] = {}
        for i, p in enumerate(_in_order(page)):
            for doc_id in self._where.get(p, ()):
                at.setdefault(doc_id, []).append(i)
        for doc_id, places in at.items():
            if doc_id in hits or len(places) < QUOTED * PASSAGE:
                continue
            most = first = 0
            for last, place in enumerate(places):
                while places[first] <= place - PASSAGE:
                    first += 1
                most = max(most, last - first + 1)
            if most >= QUOTED * PASSAGE:
                hits[doc_id] = Match(doc_id, most / PASSAGE, True)
        return sorted(hits.values(), key=lambda m: (m.passage, -m.containment))


def _field(b: bytes) -> bytes:
    if len(b) > MAX_FIELD:
        raise LeakWatchError("field too long")
    return struct.pack(">I", len(b)) + b


def finding_entry(doc_id: str, artefact: bytes, source: str, seen_at: int,
                  hasher: Hasher = DEFAULT_HASHER) -> bytes:
    """Log entry for a found copy: the copy's hash (not the copy), the matched
    document, where it was found and when (Unix seconds)."""
    if seen_at < 0:
        raise LeakWatchError("seen_at must be Unix seconds")
    return (TAG + _field(doc_id.encode()) + _field(hasher(artefact))
            + _field(source.encode()) + struct.pack(">Q", seen_at))


def record_finding(log: MerkleLog, doc_id: str, artefact: bytes, source: str,
                   seen_at: int) -> int:
    """Append the finding and return its log index. Do this before any
    accusation: the decoder must only ever run on a copy already in the log."""
    return log.append(finding_entry(doc_id, artefact, source, seen_at, log._h))
