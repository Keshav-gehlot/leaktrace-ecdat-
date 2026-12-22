from pathlib import Path

import pytest

from ecdat.cbom import to_cyclonedx
from ecdat.scan import scan
from leaktrace.inventory import (
    UnmappedAlgorithm, affected, depends_on, evidence_origin, map_record, policy, refs,
)
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import DSA_VERIFIERS, MLDSASigner, Recipient, SLHDSASigner, wrap
from leaktrace.receipts import acknowledge, issue, key_id
from leaktrace.renewal import RenewalError, plan_and_renew, uncovered
from leaktrace.witness import Witness, sign_tree_head

T0 = 1_767_916_800
OLD, NEW = MLDSASigner("ml-dsa-65", seed=b"o" * 32), MLDSASigner("ml-dsa-87", seed=b"n" * 32)
SRC = Path(__file__).resolve().parent.parent / "src" / "leaktrace"


@pytest.fixture(scope="module")
def cbom():
    return to_cyclonedx(scan(SRC), "leaktrace")   # the real inventory of LeakTrace itself


def without(cbom, name):
    return {**cbom, "components": [c for c in cbom["components"] if c["name"] != name]}


def test_every_evidence_type_maps_to_cbom_components(cbom):
    log = MerkleLog()
    r = issue(log, NEW, b"d", b"s", T0)
    sth = sign_tree_head(log, NEW, T0)
    cos = Witness(OLD, NEW.public_key()).cosign(sth)
    ref = "crypto/algorithm/"
    inner = {(ref + "shake-128", "sign"), (ref + "shake-256", "sign"), (ref + "sha-384", "hash")}
    assert map_record(r, cbom) == map_record(sth, cbom) == {(ref + "ml-dsa-87", "sign")} | inner
    assert map_record(cos, cbom) == {(ref + "ml-dsa-65", "sign")} | inner
    assert {x for x, _ in map_record(wrap(Recipient().public_key(), b"k" * 32, b""), cbom)} == {
        ref + x for x in ("ml-kem-1024", "sha3-256", "sha3-512", "shake-128", "shake-256",
                          "hkdf", "sha-256", "aes-gcm")}
    with pytest.raises(TypeError):
        map_record("a string", cbom)


@pytest.mark.parametrize("missing", ["ML-DSA-87", "SHA-384", "SHAKE-256"])
def test_record_with_an_unmapped_algorithm_is_refused(cbom, missing):
    r = issue(MerkleLog(), NEW, b"d", b"s", T0)
    with pytest.raises(UnmappedAlgorithm, match="(?i)" + missing):
        map_record(r, without(cbom, missing))
    with pytest.raises(UnmappedAlgorithm):
        evidence_origin(r, r.entry(), 2026, without(cbom, missing))


def test_only_records_on_the_at_risk_component_are_renewed(cbom):
    log = MerkleLog()
    records = {"old": issue(log, OLD, b"d", b"1", T0), "new": issue(log, NEW, b"d", b"2", T0)}
    at_risk = refs(cbom)["ml-dsa-65"]
    assert affected(records, cbom, [at_risk]) == ["old"]
    signer = SLHDSASigner("slh-dsa-sha2-128s", seeds=(b"a" * 16, b"b" * 16, b"c" * 16))
    by_ref = {r: 2090 for r in refs(cbom).values()} | {at_risk: 2030}   # illustrative years
    deadlines = policy(cbom, by_ref)
    contents = {k: r.entry() for k, r in records.items()}
    archive = {k: [evidence_origin(r, contents[k], 2026, cbom)] for k, r in records.items()}
    keys = [signer.public_key()]
    deps = {k: depends_on(r) for k, r in records.items()}
    assert [r for r, *_ in uncovered(archive, contents, [2035], deadlines, DSA_VERIFIERS, keys, deps)] == ["old"]
    res = plan_and_renew(archive, contents, deadlines, 2029, 1, signer, "SHA-384", evidence_deps=deps)
    assert set(res.renewed) == {"old"} and len(archive["new"]) == 1
    assert uncovered(archive, contents, [2028, 2035], deadlines, DSA_VERIFIERS, keys, deps) == []


def test_deadline_on_a_constituent_reaches_records_that_never_name_it(cbom):
    r = issue(MerkleLog(), NEW, b"d", b"s", T0)
    assert b"SHAKE" not in r.entry().upper()
    assert affected({"r": r}, cbom, [refs(cbom)["shake-256"]]) == ["r"]
    signer = SLHDSASigner("slh-dsa-sha2-128s", seeds=(b"a" * 16, b"b" * 16, b"c" * 16))
    deadlines = policy(cbom, {x: 2090 for x in refs(cbom).values()} | {refs(cbom)["shake-256"]: 2030})
    archive, contents = {"r": [evidence_origin(r, r.entry(), 2026, cbom)]}, {"r": r.entry()}
    deps = {"r": depends_on(r)}
    res = plan_and_renew(archive, contents, deadlines, 2029, 1, signer, "SHA-384", evidence_deps=deps)
    assert res.renewed == {"r": "timestamp"}      # the signature falls, the content hash does not
    assert uncovered(archive, contents, [2035], deadlines, DSA_VERIFIERS, [signer.public_key()], deps) == []


def test_deadline_on_a_constituent_of_the_renewal_signature_is_seen(cbom):
    """SLH-DSA-SHA2-256s is built on SHA-512: a renewal made with it must not outlive SHA-512."""
    r = issue(MerkleLog(), NEW, b"d", b"s", T0)
    deadlines = policy(cbom, {x: 2090 for x in refs(cbom).values()}
                       | {refs(cbom)["ml-dsa-87"]: 2030, refs(cbom)["sha-512"]: 2030})
    archive = {"r": [evidence_origin(r, r.entry(), 2026, cbom)]}
    signer = SLHDSASigner(seeds=(b"a" * 32, b"b" * 32, b"c" * 32))
    with pytest.raises(RenewalError, match="at risk"):
        plan_and_renew(archive, {"r": r.entry()}, deadlines, 2029, 1, signer, "SHA-384",
                       evidence_deps={"r": depends_on(r)})
    assert len(archive["r"]) == 1


def test_missing_or_stray_deadlines_are_refused(cbom):
    r = issue(MerkleLog(), NEW, b"d", b"s", T0)
    archive = {"r": [evidence_origin(r, r.entry(), 2026, cbom)]}
    signer = SLHDSASigner("slh-dsa-sha2-128s", seeds=(b"a" * 16, b"b" * 16, b"c" * 16))
    part = policy(cbom, {ref: 2090 for name, ref in refs(cbom).items() if name != "ml-dsa-87"})
    with pytest.raises(RenewalError, match="ml-dsa-87"):
        plan_and_renew(archive, {"r": r.entry()}, part, 2029, 1, signer, "SHA-384",
                       evidence_deps={"r": depends_on(r)})
    no_shake = policy(cbom, {ref: 2090 for name, ref in refs(cbom).items() if name != "shake-256"})
    assert "ml-dsa-87" not in no_shake and "sha-384" in no_shake   # unknown inside, unknown outside
    with pytest.raises(UnmappedAlgorithm):
        policy(cbom, {"crypto/algorithm/md5": 2030})


def test_acknowledged_receipt_also_rests_on_the_recipients_scheme(cbom):
    me, phone = OLD, Recipient()
    ack = acknowledge(me, b"d", b"s", T0, key_id(NEW.alg, NEW.public_key()), phone.alg, phone.public_key())
    acked = issue(MerkleLog(), NEW, b"d", b"s", T0, ack, me.public_key())
    plain = issue(MerkleLog(), NEW, b"d", b"s", T0)
    assert depends_on(acked) - depends_on(plain) == {("ml-dsa-65", "sign")}
    assert affected({"acked": acked, "plain": plain}, cbom, [refs(cbom)["ml-dsa-65"]]) == ["acked"]
