"""Temporal anchoring of tree heads before renewal (docs/NOVELTY.md section 5, W3).

A new signature proves only that somebody signed something now. After an old signature
scheme breaks, anyone can make a "2026" receipt and tree head and have them re-signed. So a
renewed record counts only if its tree head was fixed by hash, before the break, in
something the verifier did not get from the accuser:

    receipt -> Merkle leaf -> tree head -> hash chain of tree heads -> pin held since before the break

* ``AnchorChain`` is the hash-chained beacon: value_i = SHA-384(tag || value_{i-1} || head_i).
* ``Pin`` is one holder's note "the chain had this length and value when I saw it at time t".
  Holders are the witnesses or any third party. Only the pin's time counts; times written
  inside heads and receipts are claims by whoever made them.
* ``check_anchored`` accepts a receipt only if at least ``need`` distinct holders have a
  matching pin, made before the break, that already covers the receipt's tree head.

Assumed, not shown here: the verifier gets the pins from the holders themselves, fewer than
``need`` of them are dishonest, and SHA-384 stays collision resistant. No signature is
checked against a broken scheme: the chain above is hashes only.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

from .merkle import DEFAULT_HASHER, verify_inclusion
from .receipts import MAX_SIG, Receipt, _field
from .witness import SignedTreeHead

TAG = b"leaktrace/anchor/v1"
START = b"\x00" * 48


@dataclass(frozen=True)
class Pin:
    holder: str
    length: int      # heads in the chain when the holder saw it
    value: bytes     # chain value at that length
    held_since: int  # when the holder recorded it (the holder's clock)


def head_digest(sth: SignedTreeHead) -> bytes:
    return hashlib.sha384(TAG + b"/head" + _field(sth.body()) + _field(sth.signature, MAX_SIG)).digest()


def extend(value: bytes, digest: bytes) -> bytes:
    return hashlib.sha384(TAG + b"/link" + _field(value) + _field(digest)).digest()


class AnchorChain:
    """Append-only hash chain over tree heads; keeps the head digests, which are public."""

    def __init__(self, digests: Iterable[bytes] = ()) -> None:
        self.digests: list[bytes] = []
        self.value = START
        for d in digests:
            self._add(d)

    def _add(self, digest: bytes) -> None:
        self.digests.append(digest)
        self.value = extend(self.value, digest)

    def append(self, sth: SignedTreeHead) -> int:
        """Adds a head and returns its position."""
        self._add(head_digest(sth))
        return len(self.digests) - 1

    def pin(self, holder: str, now: int) -> Pin:
        return Pin(holder, len(self.digests), self.value, now)


def _value_at(digests: Sequence[bytes], length: int) -> bytes:
    value = START
    for d in digests[:length]:
        value = extend(value, d)
    return value


def check_anchored(receipt: Receipt, sth: SignedTreeHead, inclusion_proof: Sequence[bytes],
                   digests: Sequence[bytes], position: int, pins: Iterable[Pin], broken_at: int,
                   need: int = 1, hasher=DEFAULT_HASHER) -> str | None:
    """None if the receipt was fixed before ``broken_at``, else the reason it is refused."""
    if need < 1:
        return "need at least one pin"
    if not 0 <= receipt.log_index < sth.tree_size or not verify_inclusion(
            hasher(b"\x00" + receipt.entry()), receipt.log_index, sth.tree_size, list(inclusion_proof),
            sth.root, hasher):
        return "receipt is not included in the tree head"
    if not 0 <= position < len(digests) or digests[position] != head_digest(sth):
        return "tree head is not in the anchor chain"
    holders = {p.holder for p in pins if p.held_since < broken_at and position < p.length <= len(digests)
               and _value_at(digests, p.length) == p.value}
    if len(holders) < need:
        return "no anchor from before the break covers this tree head"
    return None


def renewal_content(receipt: Receipt, sth: SignedTreeHead) -> bytes:
    """What a renewal chain commits to: the logged receipt together with its tree head, so a
    renewal link hashes the checkpoint as well as the receipt."""
    return TAG + b"/renewal" + _field(receipt.entry(), 4 * MAX_SIG) + _field(head_digest(sth))
