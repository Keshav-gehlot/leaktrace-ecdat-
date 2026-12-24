"""End-to-end demo for Review 1:  python -m leaktrace.demo [--out DIR]

receipt -> Merkle log -> witnessed tree head -> inclusion proof -> key release -> decrypt,
then seven attacks the system must refuse, then an ECDAT scan of LeakTrace's own code.

Signatures are ML-DSA-87 and the released key is wrapped to the recipient with ML-KEM-1024
(pqcore); the ECDAT step checks that no quantum-vulnerable algorithm is left in LeakTrace.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .gate import GateRefused, KeyReleaseGate, ReleaseRequest
from .merkle import MerkleLog
from .pqcore import MLDSASigner, PQError, Recipient
from .receipts import Receipt, acknowledge, issue, key_id
from .witness import EquivocationError, Witness, WitnessError, sign_tree_head

T0 = 1_767_916_800   # 9 Jan 2027 00:00 UTC, fixed so runs are comparable


def step(n, text):
    print(f"\n[{n}] {text}")


def ok(text):
    print(f"    OK      {text}")


def refused(text, reason):
    print(f"    REFUSED {text}: {reason}")


def run(out: Path | None = None) -> dict:
    result = {"released": False, "refused": [], "cbom_components": []}

    step(1, "Set up: distributor, log operator, 3 witnesses (quorum k = 2)")
    log, dist, op = MerkleLog(), MLDSASigner(), MLDSASigner()
    wsigners = [MLDSASigner() for _ in range(3)]
    witnesses = [Witness(s, op.public_key()) for s in wsigners]
    wkeys = {key_id(s.alg, s.public_key()): (s.alg, s.public_key()) for s in wsigners}
    alice, alice_sig = Recipient(), MLDSASigner()
    enrolled = {key_id(alice_sig.alg, alice_sig.public_key()): (alice_sig.alg, alice_sig.public_key())}
    ok(f"keys generated: {dist.alg.upper()} for distributor, operator and witnesses; "
       f"{alice.alg.upper()} and {alice_sig.alg.upper()} for the recipient")

    step(2, "Distributor encrypts the document with AES-256-GCM; the gate holds the key")
    doc_id, plaintext = b"board-minutes-2027-01", b"Q3 board minutes: confidential draft."
    dkey, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    ciphertext = AESGCM(dkey).encrypt(nonce, plaintext, doc_id)
    gate = KeyReleaseGate(dist.public_key(), op.public_key(), wkeys, k=2, document_keys={doc_id: dkey},
                          recipient_keys=enrolled)
    ok(f"ciphertext {len(ciphertext)} bytes, sha256 {hashlib.sha256(ciphertext).hexdigest()[:16]}...")

    step(3, "Release to a recipient: both sign, and the receipt is appended to the log")
    for i in range(2):
        issue(log, dist, b"earlier-doc-%d" % i, b"s-%d" % i, T0 - 3600)
    framed = issue(log, dist, doc_id, b"recipient-alice/session-0", T0 - 60)   # Alice never signed this one
    ack = acknowledge(alice_sig, doc_id, b"recipient-alice/session-1", T0, key_id(dist.alg, dist.public_key()),
                      alice.alg, alice.public_key())
    receipt = issue(log, dist, doc_id, b"recipient-alice/session-1", T0, ack, alice_sig.public_key())
    ok(f"receipt at log index {receipt.log_index}, log size {log.size}")

    step(4, "Operator signs the tree head; witnesses check it and cosign")
    sth = sign_tree_head(log, op, T0 + 60)
    cos = [w.cosign(sth) for w in witnesses[:2]]
    ok(f"tree size {sth.tree_size}, root {sth.root.hex()[:16]}..., cosigned by 2 of 3 (one offline)")

    step(5, "Recipient asks for the key with receipt + witnessed head + inclusion proof")
    req = ReleaseRequest(receipt, sth, cos, log.inclusion_proof(receipt.log_index, sth.tree_size))
    wrapped = gate.release_wrapped(req, alice.public_key())
    key = alice.unwrap(wrapped, receipt.body())
    assert AESGCM(key).decrypt(nonce, ciphertext, doc_id) == plaintext
    result["released"] = True
    ok(f"all six checks passed; key released wrapped to Alice "
       f"({alice.alg.upper()}, {len(wrapped.kem_ciphertext)}-byte ciphertext)")
    ok("Alice unwraps the key and the document decrypts")
    try:
        Recipient().unwrap(wrapped, receipt.body())
        print("    !! another recipient opened the wrapped key")
    except PQError:
        refused("someone else intercepts the wrapped key", "only Alice's ML-KEM key opens it")
        result["refused"].append("intercepted wrapped key")

    step(6, "Attacks that must be refused")
    attacks = {
        "forged receipt (signature changed)":
            dataclasses.replace(req, receipt=dataclasses.replace(receipt, signature=bytes(len(receipt.signature)))),
        "receipt edited to another document":
            dataclasses.replace(req, receipt=dataclasses.replace(receipt, document_id=b"payroll-2027")),
        "tree head with only 1 witness cosignature":
            dataclasses.replace(req, cosignatures=cos[:1]),
    }
    unsigned = Receipt(doc_id, b"off-the-books", T0, 1, dist.alg, key_id(dist.alg, dist.public_key()), b"")
    ghost = dataclasses.replace(unsigned, signature=dist.sign(unsigned.body()))
    attacks["validly signed receipt that was never logged"] = ReleaseRequest(
        ghost, sth, cos, log.inclusion_proof(1, sth.tree_size))
    attacks["logged receipt in Alice's name that Alice never signed"] = ReleaseRequest(
        framed, sth, cos, log.inclusion_proof(framed.log_index, sth.tree_size))
    for name, bad in attacks.items():
        try:
            gate.release(bad)
            print(f"    !! RELEASED {name}")
        except GateRefused as e:
            refused(name, e.reason)
            result["refused"].append(name)

    try:
        gate.release_wrapped(req, Recipient().public_key())
        print("    !! WRAPPED to a key Alice did not name")
    except GateRefused as e:
        refused("delivery to a key Alice did not name", e.reason)
        result["refused"].append("swapped delivery key")

    rolled = MerkleLog()
    for i in range(2):
        rolled.append(b"x%d" % i)
    try:
        witnesses[0].cosign(sign_tree_head(rolled, op, T0 + 120))
        print("    !! COSIGNED rolled-back log")
    except WitnessError as e:
        refused("operator shows a smaller, rewritten log", e)
        result["refused"].append("rollback")
    fork = MerkleLog()
    for i in range(sth.tree_size):
        fork.append(b"fork-%d" % i)
    try:
        witnesses[1].cosign(sign_tree_head(fork, op, T0 + 180))
        print("    !! COSIGNED forked log")
    except EquivocationError:
        refused("operator shows a second log of the same size", "equivocation; witness keeps both heads as evidence")
        result["refused"].append("equivocation")

    step(7, "ECDAT: scan LeakTrace's own source and write a signed CycloneDX 1.6 CBOM")
    from ecdat.cbom import sign, to_cyclonedx, verify
    from ecdat.scan import scan
    findings = scan(Path(__file__).resolve().parent)
    cbom = to_cyclonedx(findings, "leaktrace")
    signer = MLDSASigner()
    sig = sign(cbom, signer)
    assert verify(cbom, sig, signer.public_key())
    for c in cbom["components"]:
        q = c["properties"][0]["value"]
        where = ", ".join(f'{o["location"]}:{o["line"]}' for o in c.get("evidence", {}).get("occurrences", ())) or "used inside another scheme in this list"
        print(f"    {c['name']:<18} {q:<8} {where}")
        result["cbom_components"].append((c["name"], q))
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / "cbom-leaktrace.json").write_text(json.dumps(cbom, indent=2) + "\n")
        (out / "cbom-leaktrace.json.sig.json").write_text(
            json.dumps({**sig, "public_key": signer.public_key().hex()}, indent=2) + "\n")
        ok(f"CBOM and signature written to {out}")
    vulnerable = [n for n, q in result["cbom_components"] if q == "vulnerable"]
    print(f"\nDone: key released once, {len(result['refused'])} attacks refused, "
          f"quantum-vulnerable algorithms in LeakTrace itself: {', '.join(vulnerable) or 'none'}.")
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="leaktrace.demo")
    ap.add_argument("--out", type=Path, default=None, help="write the CBOM and its signature here")
    run(ap.parse_args(argv).out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
