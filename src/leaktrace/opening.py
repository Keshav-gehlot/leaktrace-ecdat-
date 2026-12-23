"""RESEARCH PROTOTYPE: from a marked Word file to the opening of the mark for an accusation.

Joins a mark (``lettermark.py`` or ``wording.py``), the candidate delivery with dealers (``embedding.py``) and the scoring rule
fixed in the log beforehand (``accusation.py``). Nothing here is reviewed or adopted; the server uses it only for personal copies, an experiment that is off by default (personal.py):
docs/paper/EMBEDDING_PROTOCOL.md says what is open. A "guilty" from this code is a test result, not a finding about a person.

Before the first release the distributor calls ``publish`` and logs ``Release.entry`` and the parameters' entry. After a
leak three parties act in this order, and nobody has to show more than the step needs:

1. ``Release.read``: the distributor opens the package's keys, and the symbols are read out of the leaked file.
2. ``answer``: each dealer scores its own segment in private and opens it only if it passes. Otherwise it hands over the
   commitment again, which says nothing about the bits: an innocent recipient's codeword stays closed.
3. ``verdict``: anybody with a witnessed head and the enrolled keys repeats every step from the published material.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping, Sequence

from . import embedding, lettermark, wording
from .accusation import AccusationError, Parameters, Segment, judge, score
from .merkle import DEFAULT_HASHER, verify_inclusion
from .receipts import Receipt, _field, verify_logged

TAG = b"leaktrace/opening/v1"
CARRIERS = {"letters": lettermark, "wording": wording}


@dataclass(frozen=True)
class Release:
    """What everybody receives: the document without its marked letters, and both versions of those, encrypted."""
    skeleton: lettermark.Skeleton
    package: embedding.Package
    carrier: str = "letters"        # or "wording": what the mark is made of

    def entry(self) -> bytes:
        """What goes into the log. It binds the skeleton too, so that nobody can choose later where the mark is read."""
        return TAG + (b"" if self.carrier == "letters" else b"/" + self.carrier.encode()) + _field(self.package.entry()) + _field(
            hashlib.sha384(self.skeleton.data).digest())

    def finish(self, shares: Sequence[embedding.Share], masked: embedding.Keys) -> bytes:
        """The recipient's own file, put together on the recipient's device."""
        return CARRIERS[self.carrier].assemble(self.skeleton, embedding.open_copy(self.package, shares, masked))

    def read(self, keys: embedding.Keys, copy: bytes | str) -> list[int | None]:
        """The symbols in a leaked .docx or .pdf, or for wordings in the text of any file. Keys other than the logged ones do not open anything."""
        if len(keys) != self.skeleton.positions or len(keys) != len(self.package.ciphertexts):
            raise AccusationError("the keys do not cover the package")
        versions = [tuple(self.package.open_block(i, b, pair[b]) for b in (0, 1)) for i, pair in enumerate(keys)]
        return CARRIERS[self.carrier].read(self.skeleton, versions, copy)


def publish(document_id: bytes, docx: bytes, length: int) -> tuple[Release, embedding.Keys]:
    """Run once by the distributor, for a codeword of ``length`` symbols."""
    skeleton, versions = lettermark.prepare(docx, length)
    if skeleton.positions < length:
        raise AccusationError(f"the document has room for {skeleton.positions} symbols, {length} are needed")
    package, keys = embedding.publish(document_id, versions)
    return Release(skeleton, package), keys


def answer(params: Parameters, index: int, segment: Segment, found: Sequence[int | None]) -> Segment | bytes:
    """A dealer's reply about one recipient: the opened segment if it passes, else its commitment."""
    passed = score(params.part(params.bias, index), segment.bits, params.part(found, index)) > params.threshold
    return segment if passed else segment.commitment(params, index)


@dataclass(frozen=True)
class Case:
    """Everything a judge needs about one document, besides the leaked file and the answers."""
    params: Parameters
    params_index: int
    release: Release
    release_index: int
    keys: embedding.Keys


def verdict(case: Case, copy: bytes | str, receipt: Receipt, answers: Sequence[Segment | bytes], log_key: bytes, tree_size: int,
            root: bytes, proofs: Mapping[int, Sequence[bytes]], recipient_keys: Mapping[bytes, tuple[str, bytes]], *,
            trials: int, false_rate: float, hasher=DEFAULT_HASHER) -> tuple[str, tuple[int, ...]]:
    """(verdict, score of each segment) for one recipient, or AccusationError if the evidence does not hold together.

    ``tree_size`` and ``root`` are those of a head already checked with ``witness.verify_witnessed``; ``proofs`` holds
    the inclusion proof for each of the three log entries by its index."""
    if case.release.package.document_id != receipt.document_id:
        raise AccusationError("the package is for another document")
    if not case.release_index < receipt.log_index:
        raise AccusationError("the package was not logged before the release")
    if not {case.params_index, case.release_index, receipt.log_index} <= proofs.keys():
        raise AccusationError("a proof of inclusion is missing")
    if not 0 <= case.release_index < tree_size or not verify_inclusion(
            hasher(b"\x00" + case.release.entry()), case.release_index, tree_size, list(proofs[case.release_index]), root, hasher):
        raise AccusationError("the package is not the one in the log")
    if not verify_logged(receipt, log_key, tree_size, list(proofs[receipt.log_index]), root, hasher):
        raise AccusationError("the receipt is not in the log")
    try:
        found = case.release.read(case.keys, copy)
    except (embedding.EmbeddingError, lettermark.MarkError) as e:
        raise AccusationError(str(e)) from e
    return judge(case.params, case.params_index, proofs[case.params_index], receipt, tree_size, root, answers, found,
                 recipient_keys, trials=trials, false_rate=false_rate, hasher=hasher)
