from pathlib import Path

import pytest

from ecdat.cbom import to_cyclonedx
from ecdat.scan import scan
from leaktrace.inventory import (
    UnmappedAlgorithm, affected, evidence_origin, map_record, policy, refs,
)
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import DSA_VERIFIERS, MLDSASigner, Recipient, SLHDSASigner, wrap
from leaktrace.receipts import issue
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
    assert map_record(r, cbom) == map_record(sth, cbom) == {(ref + "ml-dsa-87", "sign"), (ref + "sha-384", "hash")}
    assert map_record(cos, cbom) == {(ref + "ml-dsa-65", "sign"), (ref + "sha-384", "hash")}
    assert {x for x, _ in map_record(wrap(Recipient().public_key(), b"k" * 32, b""), cbom)} == {
        ref + "ml-kem-1024", ref + "hkdf", ref + "sha-256", ref + "aes-gcm"}
    with pytest.raises(TypeError):
        map_record("a string", cbom)


@pytest.mark.parametrize("missing", ["ML-DSA-87", "SHA-384"])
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
    assert [r for r, *_ in uncovered(archive, contents, [2035], deadlines, DSA_VERIFIERS, keys)] == ["old"]
    res = plan_and_renew(archive, contents, deadlines, 2029, 1, signer, "SHA-384")
    assert set(res.renewed) == {"old"} and len(archive["new"]) == 1
    assert uncovered(archive, contents, [2028, 2035], deadlines, DSA_VERIFIERS, keys) == []


def test_missing_or_stray_deadlines_are_refused(cbom):
    r = issue(MerkleLog(), NEW, b"d", b"s", T0)
    archive = {"r": [evidence_origin(r, r.entry(), 2026, cbom)]}
    signer = SLHDSASigner("slh-dsa-sha2-128s", seeds=(b"a" * 16, b"b" * 16, b"c" * 16))
    part = policy(cbom, {refs(cbom)["sha-384"]: 2090, refs(cbom)["slh-dsa-sha2-128s"]: 2090})
    with pytest.raises(RenewalError, match="ml-dsa-87"):
        plan_and_renew(archive, {"r": r.entry()}, part, 2029, 1, signer, "SHA-384")
    with pytest.raises(UnmappedAlgorithm):
        policy(cbom, {"crypto/algorithm/md5": 2030})
