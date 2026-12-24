"""Counted comparisons: every file that is compared with a document's personal copies gets a number that nobody can hide later.

Why. Compare enough files and an innocent person's copy fits one of them by chance. An error rate for one comparison therefore
says nothing about an accusation by somebody who compared a thousand files and shows the one that fitted. So

1. the server reads a found file and gives the witness the reading, the wording at each place;
2. the witness, who alone can compare, gives this reading the document's next number and signs that: a ``Look``. There is no
   result yet, so the number cannot depend on it;
3. the server has to put the look into the log. The witness compares nothing before it has seen the look there, under a state
   of the log that it signed itself;
4. the later the number, the more has to fit (accusation.stage). All looks together, without an end, stay within the rate that
   was fixed in the log before the first copy was given out (proofs/Numbers.v, wrong_report).

Each look holds the hash of the one before. Whoever is shown a match sees its number, sees every earlier look in the log, and
calculates the rule for that number (``check``). Two different looks with one number and one signature prove that the witness
lied. What this cannot show: a witness that works together with the server can compare files without a number. The reading's
hash is salted, so the log alone tells nobody what was compared.

Nothing here knows the server or its database: verify.py uses it too.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import struct
from dataclasses import dataclass, replace
from typing import Sequence

from .accusation import AccusationError
from .receipts import VERIFIERS, _field, key_id

TAG = b"leaktrace/look/v1"
RATE = 1e-3             # the chance of ever naming somebody whose copy it is not, for one document and any number of files, as long as
RECEIPTS = 100          # at most so many copies are given out


def statement(body: dict, tag: bytes) -> bytes:
    """What a witness signs when it answers the server."""
    return tag + b"/witness" + json.dumps({k: v for k, v in body.items() if k != "signature"}, sort_keys=True, separators=(",", ":")).encode()


def reading_hash(reading: str, salt: bytes) -> bytes:
    return hashlib.sha384(TAG + b"/reading" + _field(salt) + reading.encode()).digest()


@dataclass(frozen=True)
class Look:
    document_id: bytes
    rule: bytes             # the commitment of the document's Parameters
    number: int             # 1 for the first file that this witness compared for the document
    reading: bytes          # reading_hash
    previous: bytes         # digest of the look before, empty for the first
    witness: bytes          # key ID
    at: int                 # the witness's own clock
    signature: bytes = b""

    def message(self) -> bytes:
        return (TAG + _field(self.document_id) + _field(self.rule) + struct.pack(">QQ", self.number, self.at) + _field(self.reading)
                + _field(self.previous) + _field(self.witness))

    def entry(self) -> bytes:
        """What goes into the log: the look and the hash of its signature."""
        return self.message() + _field(hashlib.sha384(self.signature).digest())

    def digest(self) -> bytes:
        return hashlib.sha384(self.entry()).digest()

    def json(self) -> dict:
        return {"document_id": self.document_id.decode(), "number": self.number, "at": self.at} | {
            f: getattr(self, f).hex() for f in ("rule", "reading", "previous", "witness", "signature")}


def look_from(d: dict) -> Look:
    if type(d["number"]) is not int or type(d["at"]) is not int or not 0 < d["number"] < 1 << 63 or not 0 <= d["at"] < 1 << 63:
        raise ValueError("a look needs a number and a time")
    return Look(d["document_id"].encode(), number=d["number"], at=d["at"], **{f: bytes.fromhex(d[f]) for f in ("rule", "reading", "previous", "witness", "signature")})


def take(signer, document_id: bytes, rule: bytes, reading: str, before: Look | None, at: int) -> tuple[Look, bytes]:
    """The next look, signed, and the salt of its reading. The witness keeps both before it shows them to anybody."""
    salt = secrets.token_bytes(32)
    look = Look(document_id, rule, before.number + 1 if before else 1, reading_hash(reading, salt), before.digest() if before else b"",
                key_id(signer.alg, signer.public_key()), at)
    return replace(look, signature=signer.sign(look.message())), salt


def signed(look: Look, key: tuple[str, bytes]) -> bool:
    return look.witness == key_id(*key) and VERIFIERS[key[0]](key[1], look.message(), look.signature)


def check(looks: Sequence[Look], key: tuple[str, bytes], document_id: bytes, rule: bytes) -> None:
    """The looks of one witness, first to last, leave none out and belong to one document and one rule. Raises AccusationError.
    That they are in the log is for the caller to check."""
    before = b""
    for n, look in enumerate(looks, 1):
        if look.number != n:
            raise AccusationError(f"comparison {n} is missing: the next one shown has the number {look.number}")
        if (look.document_id, look.rule) != (document_id, rule):
            raise AccusationError(f"comparison {n} belongs to another document or another rule")
        if look.previous != before or not signed(look, key):
            raise AccusationError(f"comparison {n} was not signed by this witness as the one after comparison {n - 1}")
        before = look.digest()
    if not looks:
        raise AccusationError("no comparison is shown")
