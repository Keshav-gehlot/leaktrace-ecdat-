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
- crawl(): fetch PUBLIC https pages and files (PDF, Office and so on, see extract.py) only, honour robots.txt, refuse URLs that
  carry credentials. The fetcher is injected; this module opens no sockets.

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
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

from .extract import Unreadable, text_of
from .merkle import DEFAULT_HASHER, Hasher, MerkleLog

TAG = b"leaktrace/leakwatch/finding/v1"
K = 10          # characters per k-gram
WINDOW = 4      # winnowing window: any shared run of K + WINDOW - 1 chars is caught
MIN_PRINTS = 8  # suspects shorter than this many fingerprints are not judged
THRESHOLD = 0.5  # containment needed to report a match
MAX_CELLS = 64     # cells of one row that are paired
MAX_PAIRS = 200_000  # pairs kept for one document
USER_AGENT = "LeakTrace-LeakWatch"
MAX_FIELD = 2048


class LeakWatchError(ValueError):
    pass


def normalise(text: str) -> str:
    """Case-fold, NFKC, keep letters and digits only (spacing and punctuation
    are what reformatting changes, so they carry no evidence)."""
    t = unicodedata.normalize("NFKC", text).casefold()
    return "".join(c for c in t if c.isalnum())


def fingerprint(text: str, k: int = K, window: int = WINDOW) -> set[int]:
    s = normalise(text)
    if len(s) < k:
        return set()
    hashes = [int.from_bytes(hashlib.blake2b(s[i:i + k].encode(), digest_size=8).digest(), "big")
              for i in range(len(s) - k + 1)]
    if len(hashes) <= window:
        return {min(hashes)}
    # Robust winnowing: keep the minimum of each window (rightmost on ties).
    prints = set()
    for i in range(len(hashes) - window + 1):
        w = hashes[i:i + window]
        prints.add(min(w))
    return prints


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


@dataclass
class Index:
    threshold: float = THRESHOLD
    docs: dict[str, set[int]] = field(default_factory=dict)
    _least: dict[str, int] = field(default_factory=dict, repr=False)   # see _pairs_found

    def register(self, doc_id: str, text: str) -> None:
        prints = fingerprint(text)
        if len(prints) < MIN_PRINTS:
            raise LeakWatchError("document too short to fingerprint")
        self.docs[doc_id] = prints.union(heapq.nlargest(MAX_PAIRS, pairs(text)))
        self._least.pop(doc_id, None)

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


Fetch = Callable[[str], tuple[int, bytes | str]]


def _read(body: bytes | str) -> tuple[bytes, str]:
    """What was fetched, and its text; no text if it is an archive or protected, or a picture without OCR here."""
    raw = body.encode() if isinstance(body, str) else body
    try:
        return raw, text_of(raw, ocr=True)
    except Unreadable:
        return raw, ""


def _allowed_url(url: str) -> bool:
    u = urlsplit(url)
    # ponytail: public https pages only; no login, so a URL with credentials is refused outright
    return u.scheme == "https" and bool(u.hostname) and u.username is None and u.password is None


def crawl(urls: Iterable[str], fetch: Fetch) -> Iterator[tuple[str, bytes | str]]:
    """Yield (url, body) for each public https page that robots.txt allows and
    that answers 200. Refused or failed URLs are skipped silently."""
    robots: dict[str, RobotFileParser] = {}
    for url in urls:
        if not _allowed_url(url):
            continue
        u = urlsplit(url)
        origin = f"https://{u.netloc}"
        if origin not in robots:
            rp = RobotFileParser()
            status, body = fetch(origin + "/robots.txt")
            if status == 200:
                rp.parse(_read(body)[1].splitlines())
            elif status in (401, 403):
                rp.disallow_all = True  # same rule as the stdlib: access-controlled site, stay out
            else:
                rp.allow_all = True     # no robots.txt: crawling is permitted
            robots[origin] = rp
        if not robots[origin].can_fetch(USER_AGENT, url):
            continue
        status, body = fetch(url)
        if status == 200:
            yield url, body


def scan(index: Index, urls: Iterable[str], fetch: Fetch, log: MerkleLog,
         seen_at: int) -> list[tuple[str, Match, int]]:
    """Crawl, match and log every hit. Returns (url, match, log index)."""
    found = []
    for url, body in crawl(urls, fetch):
        raw, text = _read(body)
        for m in index.match(text):
            found.append((url, m, record_finding(log, m.doc_id, raw, url, seen_at)))
    return found


def http_fetch(url: str, timeout: float = 20, max_bytes: int = 24 * 1024 * 1024) -> tuple[int, bytes]:
    """Real fetcher for crawl(): GET with our user agent, size-capped; (0, b"") on network errors."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https only, checked by crawl)
            return r.status, r.read(max_bytes)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, b""


def scan_to_server(urls: Iterable[str], fetch: Fetch, http, now: int) -> list[dict]:
    """Public scan against the central server: fingerprints from GET /prints,
    each copy found sent to POST /findings/public. `http(method, path, body)` -> JSON."""
    index = Index.load(http("GET", "/prints", None))
    sent = []
    for url, body in crawl(urls, fetch):
        raw, text = _read(body)
        for m in index.match(text):
            f = {"doc_id": m.doc_id, "source": url, "sha384": DEFAULT_HASHER(raw).hex(),
                 "containment": round(m.containment, 3), "seen_at": now}
            http("POST", "/findings/public", f)
            sent.append(f)
    return sent


def main(argv: list[str] | None = None) -> None:
    import argparse
    import json
    import os
    import time

    from .agent import _http
    ap = argparse.ArgumentParser(description="LeakWatch public scan: crawl public pages, report copies to the central server")
    ap.add_argument("command", choices=["scan"])
    ap.add_argument("--urls", required=True, help="file with one https URL per line")
    ap.add_argument("--server", required=True, help="central server URL; admin token from env LEAKTRACE_ADMIN_TOKEN")
    a = ap.parse_args(argv)
    token = os.environ.get("LEAKTRACE_ADMIN_TOKEN", "")
    urls = [u.strip() for u in open(a.urls) if u.strip() and not u.startswith("#")]
    sent = scan_to_server(urls, http_fetch, lambda m, p, b: _http(a.server, token, m, p, b), int(time.time()))
    print(json.dumps({"urls": len(urls), "findings": len(sent)}))


if __name__ == "__main__":
    main()
