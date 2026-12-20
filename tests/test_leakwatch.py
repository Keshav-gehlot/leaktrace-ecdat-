import random

import pytest

from leaktrace.leakwatch import (
    Index,
    LeakWatchError,
    crawl,
    finding_entry,
    fingerprint,
    record_finding,
    scan,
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


class FakeWeb:
    def __init__(self, pages):
        self.pages, self.requests = pages, []

    def __call__(self, url):
        self.requests.append(url)
        return self.pages.get(url, (404, ""))


def test_crawl_honours_robots_txt():
    web = FakeWeb({
        "https://site.example/robots.txt": (200, "User-agent: *\nDisallow: /private/\n"),
        "https://site.example/pub/1": (200, "public"),
        "https://site.example/private/2": (200, "secret"),
    })
    got = list(crawl(["https://site.example/pub/1", "https://site.example/private/2"], web))
    assert got == [("https://site.example/pub/1", "public")]
    assert "https://site.example/private/2" not in web.requests


def test_crawl_refuses_http_and_credentials():
    web = FakeWeb({"http://site.example/a": (200, "x"), "https://u:p@site.example/b": (200, "y")})
    assert list(crawl(["http://site.example/a", "https://u:p@site.example/b"], web)) == []
    assert web.requests == []


def test_crawl_stays_out_when_robots_is_access_controlled():
    web = FakeWeb({"https://site.example/robots.txt": (403, ""), "https://site.example/a": (200, "x")})
    assert list(crawl(["https://site.example/a"], web)) == []


def test_crawl_skips_failed_pages():
    web = FakeWeb({"https://site.example/a": (500, "x")})
    assert list(crawl(["https://site.example/a"], web)) == []


def test_scan_logs_only_matching_pages(index):
    leaked = synthetic_doc(1)
    web = FakeWeb({
        "https://paste.example/leak": (200, "Leaked!! " + leaked.upper()),
        "https://paste.example/other": (200, synthetic_doc(50)),
    })
    log = MerkleLog()
    found = scan(index, ["https://paste.example/leak", "https://paste.example/other"], web, log, 1766300000)
    assert [(u, m.doc_id) for u, m, _ in found] == [("https://paste.example/leak", "DOC-A")]
    assert log.size == 1
