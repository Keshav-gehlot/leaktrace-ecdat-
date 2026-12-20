import copy
import json
from pathlib import Path

import pytest

from ecdat.__main__ import main
from ecdat.cbom import precision_recall, sign, to_cyclonedx, verify
from ecdat.scan import scan
from leaktrace.receipts import Ed25519Signer

SEEDED = Path(__file__).parent / "fixtures" / "ecdat_seeded"
TRUTH = json.loads((SEEDED / "ground_truth.json").read_text())


def test_seeded_set_precision_and_recall():
    # Smoke set written alongside the rules, so 1.0 here is a regression floor, not an
    # evaluation. The evaluation against CBOMkit on independent code is a later task.
    r = precision_recall(scan(SEEDED), TRUTH)
    assert (r["precision"], r["recall"]) == (1.0, 1.0), r


def test_mentions_in_comments_and_docstrings_are_not_reported():
    found = {(f.path, f.algorithm) for f in scan(SEEDED)}
    for decoy in [("py/app.py", "MD5"), ("c/tls.c", "DES"), ("c/tls.c", "MD5"),
                  ("java/Crypto.java", "DES"), ("go/sign.go", "ECDSA")]:
        assert decoy not in found


def test_precision_recall_counts_errors():
    findings = scan(SEEDED)
    truth = TRUTH[1:] + [["py/app.py", 1, "MD5"]]          # drop one, add a wrong one
    r = precision_recall(findings, truth)
    assert (r["tp"], r["fp"], r["fn"]) == (16, 1, 1)
    assert r["false_positives"] == [tuple(TRUTH[0])] and r["missed"] == [("py/app.py", 1, "MD5")]
    r = precision_recall(findings, TRUTH + [["py/app.py", 2, "MD5"]])   # 17 found, 18 true
    assert (r["precision"], r["recall"]) == (1.0, 17 / 18)


def test_cbom_groups_by_algorithm_with_quantum_class():
    doc = to_cyclonedx(scan(SEEDED), "seeded", timestamp="2026-12-20T00:00:00Z")
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    comps = {c["name"]: c for c in doc["components"]}
    rsa = comps["RSA"]
    assert rsa["cryptoProperties"]["algorithmProperties"] == {"primitive": "pke", "nistQuantumSecurityLevel": 0}
    assert {"name": "ecdat:quantum", "value": "vulnerable"} in rsa["properties"]
    assert rsa["evidence"]["occurrences"] == [{"location": "c/tls.c", "line": 6},
                                              {"location": "py/app.py", "line": 9}]
    assert "nistQuantumSecurityLevel" not in comps["AES-GCM"]["cryptoProperties"]["algorithmProperties"]


def test_cbom_is_deterministic_for_the_same_input():
    a = to_cyclonedx(scan(SEEDED), "seeded", timestamp="t")
    b = to_cyclonedx(scan(SEEDED), "seeded", timestamp="t")
    assert a == b


def test_cbom_validates_against_cyclonedx_1_6_and_the_validator_can_fail():
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    v = validation.JsonStrictValidator(SchemaVersion.V1_6)
    doc = to_cyclonedx(scan(SEEDED), "seeded")
    assert v.validate_str(json.dumps(doc)) is None
    broken = copy.deepcopy(doc)
    broken["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] = "not-a-primitive"
    assert v.validate_str(json.dumps(broken)) is not None


def test_signature_verifies_and_any_edit_breaks_it():
    doc, s = to_cyclonedx(scan(SEEDED), "seeded"), Ed25519Signer()
    sig = sign(doc, s)
    assert verify(doc, sig, s.public_key())
    edited = copy.deepcopy(doc)
    edited["components"] = [c for c in edited["components"] if c["name"] != "RC4"]   # hide a finding
    assert not verify(edited, sig, s.public_key())
    assert not verify(doc, sig, Ed25519Signer().public_key())
    assert not verify(doc, {**sig, "signature": "zz"}, s.public_key())


def test_cli_writes_cbom_and_signature(tmp_path, capsys):
    out = tmp_path / "cbom.json"
    assert main([str(SEEDED), "-o", str(out), "--target", "seeded", "--sign"]) == 0
    doc = json.loads(out.read_text())
    sig = json.loads((tmp_path / "cbom.json.sig.json").read_text())
    assert verify(doc, sig, bytes.fromhex(sig["public_key"]))
    assert "17 finding(s)" in capsys.readouterr().out
