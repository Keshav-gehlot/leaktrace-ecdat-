"""CANDIDATE client-side fingerprint delivery with dealers. Not adopted, not reviewed, not proven.

Specification, argument and limits: docs/paper/EMBEDDING_PROTOCOL.md, direction 5. In short:

1. The distributor cuts the document into blocks, marks each in two versions, encrypts every
   version under its own key and publishes one ``Package`` for all recipients; its hash is logged.
2. For each segment of a recipient's codeword one dealer draws the bits from the committed bias
   and one-time pads: both pads of a position go to the distributor, the bit and the pad for
   that bit to the recipient, and the segment's commitment to both.
3. The distributor sends every key masked with its pad. The recipient can unmask one per
   position. The distributor receives nothing that depends on the bits.
4. The recipient signs over the segment commitments (``receipts.acknowledge``) and reports only
   whether everything opened, never which block failed.

This is one-out-of-two oblivious transfer with correlations dealt in advance (Beaver 1995;
Rivest 1999), with the choice bit drawn by the dealer so that a recipient cannot pick a codeword.
Hiding the bits from the distributor and the other version from the recipient is by one-time
pad, so no later break of a public-key scheme undoes it. That holds only if the dealers' messages
travel over channels that do not themselves rest on public-key encryption.

A dealer working with the distributor exposes its own segment; one working with a recipient lets
that recipient remove the mark from its segment. ``accusation.Parameters.faulty`` counts both.

Blocks are opaque bytes here. Making two versions of a block that look alike and survive a
photo of the screen is the watermark's job: ``lettermark.py`` is a first try for Word files.
"""

from __future__ import annotations

import hashlib
import secrets
import struct
from dataclasses import dataclass
from typing import Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .accusation import P_ONE, SALT_LEN, Parameters, Segment, mark_commitment
from .receipts import _field

TAG = b"leaktrace/embedding/v1"
KEY_LEN = 32
_NONCE = bytes(12)   # every key encrypts exactly one block, so a fixed nonce is never reused


class EmbeddingError(ValueError):
    pass


def _sha384(b: bytes) -> bytes:
    return hashlib.sha384(b).digest()


def _aad(document_id: bytes, position: int, bit: int) -> bytes:
    return TAG + b"/block" + _field(document_id) + struct.pack(">QB", position, bit)


@dataclass(frozen=True)
class Package:
    """The same for every recipient. ``key_hashes`` stop one ciphertext from opening two ways
    (AES-GCM alone does not commit to its key)."""
    document_id: bytes
    ciphertexts: tuple[tuple[bytes, bytes], ...]
    key_hashes: tuple[tuple[bytes, bytes], ...]

    def entry(self) -> bytes:
        """What goes into the log before the first release."""
        h = hashlib.sha384()
        for pair in (*self.ciphertexts, *self.key_hashes):
            for x in pair:
                h.update(struct.pack(">Q", len(x)) + x)
        return TAG + b"/package" + _field(self.document_id) + struct.pack(">Q", len(self.ciphertexts)) + _field(h.digest())

    def open_block(self, position: int, bit: int, key: bytes) -> bytes:
        if _sha384(key) != self.key_hashes[position][bit]:
            raise EmbeddingError("copy does not open")
        try:
            return AESGCM(key).decrypt(_NONCE, self.ciphertexts[position][bit], _aad(self.document_id, position, bit))
        except InvalidTag:
            raise EmbeddingError("copy does not open") from None


Keys = tuple[tuple[bytes, bytes], ...]


def publish(document_id: bytes, versions: Sequence[tuple[bytes, bytes]]) -> tuple[Package, Keys]:
    """Run once by the distributor. ``versions[i]`` is block i marked 0 and marked 1."""
    keys = tuple((secrets.token_bytes(KEY_LEN), secrets.token_bytes(KEY_LEN)) for _ in versions)
    return Package(document_id, tuple(tuple(AESGCM(k[b]).encrypt(_NONCE, v[b], _aad(document_id, i, b)) for b in (0, 1))
                                      for i, (v, k) in enumerate(zip(versions, keys))),
                   tuple((_sha384(a), _sha384(b)) for a, b in keys)), keys


@dataclass(frozen=True)
class Share:
    """What a dealer sends the recipient: the segment, and the pad for each of its bits."""
    segment: Segment
    pads: tuple[bytes, ...]


def deal(params: Parameters, index: int) -> tuple[Keys, Share, bytes]:
    """Run by the dealer of segment ``index``, once per recipient and attempt.

    Returns (pads for the distributor, share for the recipient, commitment for both). The dealer
    must first check that ``params`` is what the log commits to, and keeps the segment to open it
    if this recipient is ever accused."""
    bias = params.part(params.bias, index)
    bits = tuple(int(secrets.randbelow(P_ONE) < p) for p in bias)
    pads = tuple((secrets.token_bytes(KEY_LEN), secrets.token_bytes(KEY_LEN)) for _ in bias)
    segment = Segment(bits, secrets.token_bytes(SALT_LEN))
    return pads, Share(segment, tuple(p[b] for p, b in zip(pads, bits))), segment.commitment(params, index)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def transfer(keys: Keys, pads: Sequence[Keys]) -> Keys:
    """The distributor's one message to the recipient: every key under its pad."""
    flat = [p for segment in pads for p in segment]
    if len(flat) != len(keys):
        raise EmbeddingError("pads do not cover the package")
    return tuple((_xor(k[0], p[0]), _xor(k[1], p[1])) for k, p in zip(keys, flat))


def accept(params: Parameters, shares: Sequence[Share], commitments: Sequence[bytes]) -> bytes:
    """Recipient: check that each dealer committed to the bits it sent; returns what to sign."""
    if len(shares) != params.segments or [s.segment.commitment(params, j) for j, s in enumerate(shares)] != list(commitments):
        raise EmbeddingError("a dealer's commitment does not match its share")
    return mark_commitment(commitments)


def open_copy(package: Package, shares: Sequence[Share], masked: Keys) -> list[bytes]:
    """The recipient's copy. Fails the same way whatever is wrong and wherever: tell the
    distributor only that it failed, and start again with fresh shares."""
    bits = [b for s in shares for b in s.segment.bits]
    pads = [p for s in shares for p in s.pads]
    if not len(bits) == len(pads) == len(masked) == len(package.ciphertexts):
        raise EmbeddingError("copy does not open")
    blocks, failed = [], False
    for i, (b, pad) in enumerate(zip(bits, pads)):
        try:
            blocks.append(package.open_block(i, b, _xor(masked[i][b], pad)))
        except ValueError:
            failed = True   # go on, so that the time taken does not show where
    if failed:
        raise EmbeddingError("copy does not open")
    return blocks


def read_symbols(package: Package, keys: Keys, blocks: Sequence[bytes | None]) -> list[int | None]:
    """Judge: the symbol in each block of a leaked copy, from the keys the distributor opens.
    A block that is missing or equals neither version (or both) is None."""
    if not len(blocks) == len(keys) == len(package.ciphertexts):
        raise EmbeddingError("wrong number of blocks")
    out: list[int | None] = []
    for i, block in enumerate(blocks):
        same = [package.open_block(i, b, keys[i][b]) == block for b in (0, 1)]
        out.append(None if same[0] == same[1] else same.index(True))
    return out
