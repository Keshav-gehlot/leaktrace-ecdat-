import random

import pytest

from leaktrace.leakwatch import (
    Index,
    LeakWatchError,
    finding_entry,
    fingerprint,
    record_finding,
)
from leaktrace.merkle import MerkleLog, verify_inclusion

SYL = ["ka", "ri", "to", "men", "sa", "lo", "ver", "di", "nu", "pa", "ex", "tor", "bel", "qui", "an"]


def synthetic_doc(seed: int, words: int = 400) -> str:
    rng = random.Random(seed)
    w = ["".join(rng.choice(SYL) for _ in range(rng.randint(1, 4))) for _ in range(words)]
    return " ".join(w)


def typos(text: str, rate: float, seed: int = 7) -> str:
    rng = random.Random(seed)
    out = []
    for c in text:
        r = rng.random()
        if c.isalpha() and r < rate:
            out.append(rng.choice("abcdefghijklmnopqrstuvwxyz"))  # substitution, like OCR or retyping
        else:
            out.append(c)
    return "".join(out)


@pytest.fixture
def index():
    ix = Index()
    ix.register("DOC-A", synthetic_doc(1))
    ix.register("DOC-B", synthetic_doc(2))
    return ix


def test_exact_copy_matches_fully(index):
    hits = index.match(synthetic_doc(1))
    assert hits[0].doc_id == "DOC-A" and hits[0].containment == 1.0


def test_reformatted_copy_matches(index):
    doc = synthetic_doc(1).upper().replace(" ", "\n\n  ")
    hits = index.match(doc + " -- forwarded, page 1 of 3 --")
    assert hits[0].doc_id == "DOC-A" and hits[0].containment >= 0.95


def test_partial_excerpt_matches(index):
    doc = synthetic_doc(1)
    excerpt = doc[len(doc) // 3: len(doc) // 3 + 400]
    hits = index.match(excerpt)
    assert [h.doc_id for h in hits] == ["DOC-A"] and hits[0].containment >= 0.9


def test_retyped_copy_with_typos_matches(index):
    hits = index.match(typos(synthetic_doc(2), 0.02))
    assert hits[0].doc_id == "DOC-B" and hits[0].containment >= 0.5


def test_heavy_noise_is_not_reported(index):
    assert index.match(typos(synthetic_doc(2), 0.3)) == []


def test_unrelated_text_is_not_matched(index):
    assert index.match(synthetic_doc(99)) == []


def test_too_short_suspect_is_not_judged(index):
    assert index.match(synthetic_doc(1)[:15]) == []


def test_too_short_document_is_refused():
    with pytest.raises(LeakWatchError):
        Index().register("X", "tiny")


def test_fingerprint_ignores_case_spacing_and_punctuation():
    assert fingerprint("Hello, World! This is a test document.") == fingerprint("hello world this is a TEST document")


def test_finding_is_logged_and_provable():
    log = MerkleLog()
    log.append(b"receipt 0")
    copy = synthetic_doc(1).encode()
    i = record_finding(log, "DOC-A", copy, "https://paste.example/abc", 1766300000)
    entry = finding_entry("DOC-A", copy, "https://paste.example/abc", 1766300000)
    proof = log.inclusion_proof(i)
    assert verify_inclusion(log.leaf_hash(entry), i, log.size, proof, log.root())


@pytest.mark.parametrize("change", ["artefact", "doc", "source", "time"])
def test_swapped_copy_does_not_verify(change):
    log = MerkleLog()
    copy = synthetic_doc(1).encode()
    i = record_finding(log, "DOC-A", copy, "https://paste.example/abc", 1766300000)
    args = {"doc_id": "DOC-A", "artefact": copy, "source": "https://paste.example/abc", "seen_at": 1766300000}
    args.update({"artefact": {"artefact": copy + b"x"}, "doc": {"doc_id": "DOC-B"},
                 "source": {"source": "https://other.example/"}, "time": {"seen_at": 1766300001}}[change])
    proof = log.inclusion_proof(i)
    assert not verify_inclusion(log.leaf_hash(finding_entry(**args)), i, log.size, proof, log.root())


def test_entry_is_domain_separated():
    assert finding_entry("D", b"x", "s", 1).startswith(b"leaktrace/leakwatch/finding/v1")


def test_negative_time_is_refused():
    with pytest.raises(LeakWatchError):
        finding_entry("D", b"x", "s", -1)
