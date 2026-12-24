"""Inventory-driven renewal: deadline soundness and every way a chain must be refused.

Deadlines here are illustrative test values, not NIST IR 8547 dates.
"""
import dataclasses

import pytest

from leaktrace.pqcore import DSA_VERIFIERS, MLDSASigner, SLHDSASigner
from leaktrace.renewal import (
    HASH,
    SIGN,
    RenewalError,
    origin,
    plan_and_renew,
    uncovered,
    verify_chain,
)

DEADLINES = {"Ed25519": 2030, "SHA-1": 2028, "SHA-256": 2045, "SHA3-384": 2070,
             "ml-dsa-65": 2060, "ml-dsa-87": 2040, "slh-dsa-sha2-128s": 2080, "slh-dsa-sha2-256s": 2080}
SIGNER = MLDSASigner("ml-dsa-87", seed=bytes(32))
SIGNER2 = MLDSASigner("ml-dsa-65", seed=bytes([1]) * 32)
KEYS = [SIGNER.public_key(), SIGNER2.public_key()]
YEARS = range(2026, 2050)


def archive_with(content=b"receipt-1", hash_alg="SHA-256", sign="Ed25519"):
    return {"r1": [origin(content, 2026, hash_alg, {(sign, SIGN)})]}, {"r1": content}


def deps(arc):
    """Stands in for inventory.depends_on: here the origin links are as issued."""
    return {rid: chain[0].extra_deps for rid, chain in arc.items()}


def plan(arc, contents, deadlines, **kw):
    return plan_and_renew(arc, contents, deadlines, evidence_deps=deps(arc), **kw)


def check(arc, contents, t, expected=None):
    return verify_chain(contents.get("r1"), arc["r1"], t, DEADLINES, DSA_VERIFIERS, KEYS,
                        deps(arc)["r1"] if expected is None else expected)


def test_unrenewed_evidence_lapses_at_its_signature_deadline():
    arc, contents = archive_with()
    assert check(arc, contents, 2029)[0]
    assert not check(arc, contents, 2030)[0]


def test_timestamp_renewal_keeps_evidence_sound_to_the_horizon():
    arc, contents = archive_with()
    res = plan(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert res.renewed == {"r1": "timestamp"} and res.signatures == 1
    assert uncovered(arc, contents, range(2026, 2040), DEADLINES, DSA_VERIFIERS, KEYS, deps(arc)) == []
    assert not check(arc, contents, 2040)[0]   # the renewal's own ML-DSA-87 deadline


def test_expiring_hash_triggers_rehash_and_needs_the_content():
    arc, contents = archive_with(hash_alg="SHA-1")
    res = plan(arc, contents, DEADLINES, now=2027, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert res.renewed == {"r1": "rehash"}
    assert check(arc, contents, 2035)[0]
    arc, _ = archive_with(hash_alg="SHA-1")
    res = plan(arc, {}, DEADLINES, now=2027, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert res.needs_content == ["r1"] and not check(arc, contents, 2028)[0]


def test_timestamp_over_an_expired_hash_is_refused():
    arc, contents = archive_with(hash_alg="SHA-1")
    blind = dict(DEADLINES, **{"SHA-1": 2050, "Ed25519": 2028})   # does not know SHA-1 is weak
    plan(arc, contents, blind, now=2027, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert arc["r1"][-1].kind == "timestamp"
    ok, why = check(arc, contents, 2030)
    assert not ok and "no rehash" in why


def test_renewal_after_the_deadline_cannot_repair_evidence():
    arc, contents = archive_with()
    res = plan(arc, contents, DEADLINES, now=2030, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert res.lapsed == ["r1"] and not res.renewed


def test_renewal_with_an_at_risk_algorithm_is_refused():
    arc, contents = archive_with()
    with pytest.raises(RenewalError):
        plan(arc, contents, DEADLINES, now=2039, margin=1, signer=SIGNER, hash_alg="SHA-256")
    with pytest.raises(RenewalError):
        plan(arc, contents, DEADLINES, now=2027, margin=1, signer=SIGNER, hash_alg="SHA-1")


def test_unmapped_algorithm_is_a_policy_error():
    arc, contents = archive_with(sign="RSA")
    with pytest.raises(RenewalError):
        plan(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256")


def test_one_signature_covers_a_whole_batch():
    arc = {f"r{i}": [origin(bytes([i]), 2026, "SHA-256", {("Ed25519", SIGN)})] for i in range(50)}
    contents = {f"r{i}": bytes([i]) for i in range(50)}
    res = plan(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert len(res.renewed) == 50 and res.signatures == 1
    assert uncovered(arc, contents, [2035], DEADLINES, DSA_VERIFIERS, KEYS, deps(arc)) == []


def test_multi_hop_chain_reaches_beyond_the_first_renewal():
    arc, contents = archive_with()
    plan(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256")
    plan(arc, contents, DEADLINES, now=2039, margin=1, signer=SIGNER2, hash_alg="SHA3-384")
    assert [link.kind for link in arc["r1"]] == ["origin", "timestamp", "timestamp"]
    plan(arc, contents, DEADLINES, now=2044, margin=1, signer=SIGNER2, hash_alg="SHA3-384")
    assert arc["r1"][-1].kind == "rehash"           # SHA-256 (2045) expiring: content re-bound
    assert uncovered(arc, contents, range(2026, 2060), DEADLINES, DSA_VERIFIERS, KEYS, deps(arc)) == []


@pytest.mark.parametrize("field, value, reason", [
    ("signature", b"\x00" * 4627, "signature"),
    ("prev", b"\x00" * 32, "previous link"),
    ("index", 1, "batch"),
    ("created", 2031, "batch"),          # creation time is inside the signed leaf
    ("key", b"\x01" * 2592, "not trusted"),
])
def test_tampered_renewal_link_is_refused(field, value, reason):
    arc, contents = archive_with()
    plan(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256")
    arc["r1"][-1] = dataclasses.replace(arc["r1"][-1], **{field: value})
    ok, why = check(arc, contents, 2032)
    assert not ok and reason in why


def test_validly_signed_but_late_renewal_is_refused():
    arc, contents = archive_with()
    blind = dict(DEADLINES, Ed25519=2050)
    plan(arc, contents, blind, now=2031, margin=15, signer=SIGNER2, hash_alg="SHA3-384")
    ok, why = check(arc, contents, 2032)
    assert not ok and "after link 0 expired" in why


def test_changed_content_is_refused():
    arc, contents = archive_with(hash_alg="SHA-1")
    plan(arc, contents, DEADLINES, now=2027, margin=1, signer=SIGNER, hash_alg="SHA-256")
    assert not check(arc, {"r1": b"receipt-2"}, 2035)[0]


def test_deps_include_the_original_evidence_algorithms():
    link = origin(b"x", 2026, "SHA-256", {("Ed25519", SIGN)})
    assert link.deps == {("SHA-256", HASH), ("Ed25519", SIGN)}


def test_wrong_content_against_an_unrenewed_record_is_refused():
    arc, _ = archive_with()
    assert not check(arc, {"r1": b"receipt-2"}, 2027)[0]


def test_rehash_that_bound_other_content_is_refused():
    arc, contents = archive_with(hash_alg="SHA-1")
    plan(arc, {"r1": b"something else"}, DEADLINES, now=2027, margin=1, signer=SIGNER, hash_alg="SHA-256")
    ok, why = check(arc, contents, 2035)
    assert not ok and "rehash digest" in why


def test_slhdsa_renewal_keeps_evidence_sound_and_refuses_a_forged_batch():
    slh = SLHDSASigner("slh-dsa-sha2-128s", seeds=(b"a" * 16, b"b" * 16, b"c" * 16))
    keys = KEYS + [slh.public_key()]
    arc, contents = archive_with(hash_alg="SHA-1")
    res = plan(arc, contents, DEADLINES, now=2027, margin=1, signer=slh, hash_alg="SHA3-384")
    assert res.renewed == {"r1": "rehash"} and arc["r1"][-1].sign_alg == "slh-dsa-sha2-128s"
    assert uncovered(arc, contents, range(2026, 2070), DEADLINES, DSA_VERIFIERS, keys, deps(arc)) == []
    arc["r1"][-1] = dataclasses.replace(arc["r1"][-1], signature=bytes(7856))
    ok, why = verify_chain(contents["r1"], arc["r1"], 2035, DEADLINES, DSA_VERIFIERS, keys, deps(arc)["r1"])
    assert not ok and "signature" in why


@pytest.mark.parametrize("listed", [
    frozenset(),                                               # label removed
    frozenset({("ml-dsa-87", SIGN)}),                          # replaced by a longer-lived algorithm
    frozenset({("Ed25519", SIGN), ("ml-dsa-87", SIGN)}),       # one added
    frozenset({("Ed25519", HASH)}),                            # role changed
])
def test_changed_dependency_list_is_refused_before_and_after_renewal(listed):
    arc, contents = archive_with()
    true = deps(arc)
    arc["r1"][0] = dataclasses.replace(arc["r1"][0], extra_deps=listed)
    for t in (2027, 2035):     # before and after the Ed25519 deadline
        ok, why = check(arc, contents, t, true["r1"])
        assert not ok and "dependencies" in why
    with pytest.raises(RenewalError, match="dependencies"):    # and the planner does not skip it
        plan_and_renew(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256",
                       evidence_deps=true)
    arc, contents = archive_with()
    plan(arc, contents, DEADLINES, now=2029, margin=1, signer=SIGNER, hash_alg="SHA-256")
    arc["r1"][0] = dataclasses.replace(arc["r1"][0], extra_deps=listed)
    ok, why = check(arc, contents, 2035, listed)    # even a caller fooled about the record
    assert not ok and "previous link" in why        # is stopped by the hash in the next link


def test_dependency_lists_have_distinct_encodings():
    links = [origin(b"x", 2026, "SHA-256", d) for d in
             ((), {("ab", "c")}, {("a", "bc")}, {("a", "b"), ("a", "c")}, {("a", "b")})]
    assert len({link.encode() for link in links}) == len(links)
