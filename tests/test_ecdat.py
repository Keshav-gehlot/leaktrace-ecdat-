import copy
import json
import sys
import time
from pathlib import Path

import pytest

from ecdat.__main__ import main
from ecdat.cbom import precision_recall, sign, to_cyclonedx, verify
from ecdat.scan import scan, scan_source
from leaktrace.pqcore import MLDSASigner

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import ecdat_variants  # noqa: E402

SEEDED = Path(__file__).parent / "fixtures" / "ecdat_seeded"
TRUTH = json.loads((SEEDED / "ground_truth.json").read_text())


def test_seeded_set_precision_and_recall():
    # Smoke set written alongside the rules, so 1.0 here is a regression floor, not an
    # evaluation. The evaluation against CBOMkit on independent code is a later task.
    r = precision_recall(scan(SEEDED), TRUTH)
    assert (r["precision"], r["recall"]) == (1.0, 1.0), r


FORMS = SEEDED.parent / "ecdat_call_forms"
LIBRARY = SEEDED.parent / "ecdat_library_forms"


def strange_files():
    """One strange file must neither stop the scan nor hold it up, and the calls beside the strange part are still found."""
    many = "+".join(["'a'"] * 900)
    for name, src, expected in [
            ("joined.py", f"import hashlib as h\nh.new({many})\nh.md5(b'')\n", ["UNRESOLVED", "MD5"]),
            ("deep.py", f"import hashlib\nx = {'+'.join(['1'] * 20_000)}\nhashlib.md5(b'')\n", ["MD5"]),
            ("null.py", "import hashlib\nhashlib.md5(b'')\n\0", ["MD5"]),
            ("word.py", "m = __import__('ldap.async')\nimport hashlib\nhashlib.md5(b'')\n", ["MD5"]),
            ("imports.go", "import (\n" * 20_000 + "md5.New()\n", ["MD5"]),
            ("owners.java", "MessageDigest.getInstance(A.B);\n" * 2_000, ["UNRESOLVED"] * 2_000)]:
        start = time.process_time()
        assert [f.algorithm for f in scan_source(src, name)] == expected, name
        assert time.process_time() - start < 20, name


def test_indirect_call_forms_are_found_and_decoys_are_not():
    """Aliased imports, digests by name, constants, multi-line calls, RSA and ECDH in every
    language. Written after these forms were seen to be missed, so this is a regression set
    too: it says nothing about recall on code nobody has looked at."""
    r = precision_recall(scan(FORMS), json.loads((FORMS / "ground_truth.json").read_text()))
    assert (r["missed"], r["false_positives"]) == ([], [])
    # The same calls written in many ways. What ECDAT is known to lose is named here, so that it cannot grow unseen.
    lost = {("Python", "function in a table"), ("C", "function in brackets"), ("Go", "package names left out (dot import)")}
    answers = {}
    for language, way, name, source, algorithm in ecdat_variants.cases():
        answer, more = ecdat_variants.judge(name, source, algorithm)
        assert not more, (way, source, more)
        answers.setdefault((language, way), set()).add(answer)
    assert {k for k, v in answers.items() if "missed" in v} == lost
    assert {way for (_, way), v in answers.items() if "not resolved" in v} == {"name given to the method", "only its beginning is fixed"}
    for name, source in ecdat_variants.DECOYS:
        assert scan_source(source, name) == [], source
    strange_files()


def test_library_classes_and_functions_are_found_and_decoys_are_not():
    """Bouncy Castle's own classes, key specs, JOSE names, Go hashes passed as arguments, PyCryptodome.
    Written after CBOMkit's test files showed that these were missed (docs/ECDAT_VS_CBOMKIT.md)."""
    r = precision_recall(scan(LIBRARY), json.loads((LIBRARY / "ground_truth.json").read_text()))
    assert (r["missed"], r["false_positives"]) == ([], [])


def test_run_time_choice_is_reported_as_unresolved():
    """Never a guess: a name that is assigned twice, comes from another file or is only half known stays open."""
    for name, src in [("a.c", '#define ALG "MD5"\n#define ALG "SHA256"\nvoid f(void) { EVP_get_digestbyname(ALG); }\n'),
                      ("A.java", 'class A { void f() { MessageDigest.getInstance(Settings.ALG); } static final String ALG = "MD5"; }\n'),
                      ("A.java", 'class A { static String a = "SHA-"; void f(String b) { MessageDigest.getInstance(a + b); } }\n'),
                      ("a.py", "import hashlib\nhashlib.new('sha' + size)\n"), ("a.py", "import hashlib\nhashlib.new(f'sha{size}')\n")]:
        assert [f.algorithm for f in scan_source(src, name)] == ["UNRESOLVED"], src
    found = {(f.path, f.line) for f in scan(FORMS) if f.algorithm == "UNRESOLVED"}
    assert found == {("Forms.java", 13), ("Forms.java", 14), ("forms.c", 4), ("forms.py", 20)}
    comp = {c["name"]: c for c in to_cyclonedx(scan(FORMS), "forms")["components"]}["UNRESOLVED"]
    assert comp["cryptoProperties"]["algorithmProperties"] == {"primitive": "unknown"}
    assert {"name": "ecdat:quantum", "value": "unknown"} in comp["properties"]


@pytest.mark.parametrize("src, expected", [
    ("import hashlib\ndef f(hashlib): return hashlib.md5(b'')\n", ["MD5"]),   # text match: errs towards reporting
    ("from hashlib import md5\ndef f(md5): return md5(b'')\n", []),           # parameter hides the import
    ("def f():\n    from hashlib import md5\n    return md5(b'')\n", ["MD5"]),
    ("def f():\n    from hashlib import md5\ndef g(): return md5(b'')\n", []),  # not visible in g
    ("import hashlib\nN = 'md5'\nN = 'sha256'\nhashlib.new(N)\n", ["UNRESOLVED"]),
    ("from hashlib import md5\nmd5(b''\n", []),                              # does not parse: no imports resolved
    ("", []),
])
def test_python_name_resolution(tmp_path, src, expected):
    (tmp_path / "a.py").write_text(src)
    assert [f.algorithm for f in scan(tmp_path)] == expected


def test_cbom_lists_what_a_scheme_is_built_on(tmp_path):
    (tmp_path / "a.py").write_text('ALG = "ML-DSA-87"\nR = "SLH-DSA-SHA2-256s"\n')
    doc = to_cyclonedx(scan(tmp_path), "t")
    edges = {d["ref"].rsplit("/", 1)[1]: [x.rsplit("/", 1)[1] for x in d["dependsOn"]] for d in doc["dependencies"]}
    assert edges == {"ml-dsa-87": ["shake-128", "shake-256"], "slh-dsa-sha2-256s": ["sha-256", "sha-512"]}
    comps = {c["bom-ref"].rsplit("/", 1)[1]: c for c in doc["components"]}
    assert set(comps) == {"ml-dsa-87", "slh-dsa-sha2-256s", "shake-128", "shake-256", "sha-256", "sha-512"}
    assert "evidence" not in comps["shake-256"] and "evidence" in comps["ml-dsa-87"]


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
    for src in (FORMS, SEEDED.parents[2] / "src" / "leaktrace"):   # unresolved calls, dependency edges
        assert v.validate_str(json.dumps(to_cyclonedx(scan(src), "t"))) is None
    broken = copy.deepcopy(doc)
    broken["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] = "not-a-primitive"
    assert v.validate_str(json.dumps(broken)) is not None


def test_signature_verifies_and_any_edit_breaks_it():
    doc, s = to_cyclonedx(scan(SEEDED), "seeded"), MLDSASigner()
    sig = sign(doc, s)
    assert verify(doc, sig, s.public_key())
    edited = copy.deepcopy(doc)
    edited["components"] = [c for c in edited["components"] if c["name"] != "RC4"]   # hide a finding
    assert not verify(edited, sig, s.public_key())
    assert not verify(doc, sig, MLDSASigner().public_key())
    assert not verify(doc, {**sig, "signature": "zz"}, s.public_key())


def test_cli_writes_cbom_and_signature(tmp_path, capsys):
    out = tmp_path / "cbom.json"
    assert main([str(SEEDED), "-o", str(out), "--target", "seeded", "--sign"]) == 0
    doc = json.loads(out.read_text())
    sig = json.loads((tmp_path / "cbom.json.sig.json").read_text())
    assert verify(doc, sig, bytes.fromhex(sig["public_key"]))
    assert "17 finding(s)" in capsys.readouterr().out
