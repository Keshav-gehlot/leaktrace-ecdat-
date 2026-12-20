"""TEST-ONLY per-recipient mark. NOT the paper's design. Do not use as evidence.

The server hides a 64-bit tag, HMAC(key, document|account), in each person's
copy as invisible zero-width characters repeated every few words. A leaked
copy that still carries them names the account the copy was released to.

Why it is test-only (Keshav, 4 Dec 2026: client-side embedding is the design):
- the organisation holds the key and makes the marks, so it could plant
  someone's mark in any text and frame them;
- retyping, OCR, a screenshot or any tool that strips zero-width characters
  removes the mark.
It exists so the whole release -> leak -> identify flow can be tried end to
end while the client-side protocol (US-16, US-18) is designed and reviewed.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ZERO, ONE, START, END = "\u200b", "\u200c", "\u2060", "\u2063"
EVERY = 12  # words between repeated marks
_FRAME = re.compile(START + "([" + ZERO + ONE + "]{64})" + END)


def tag(key: bytes, doc_id: str, account_id: int) -> int:
    mac = hmac.new(key, f"{doc_id}\x00{account_id}".encode(), hashlib.sha256).digest()
    return int.from_bytes(mac[:8], "big")


def _frame(t: int) -> str:
    return START + "".join(ONE if (t >> (63 - i)) & 1 else ZERO for i in range(64)) + END


def embed(text: str, key: bytes, doc_id: str, account_id: int) -> str:
    mark = _frame(tag(key, doc_id, account_id))
    words = text.split(" ")
    return " ".join(w + mark if i % EVERY == 0 else w for i, w in enumerate(words))


def tags_in(text: str) -> set[int]:
    return {int("".join("1" if c == ONE else "0" for c in m), 2) for m in _FRAME.findall(text)}


def identify(text: str, key: bytes, doc_id: str, candidates: list[int]) -> list[int]:
    """Accounts (from the document's recipients) whose mark is in the text."""
    found = tags_in(text)
    return [a for a in candidates if tag(key, doc_id, a) in found]
