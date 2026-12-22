"""[SYNTHETIC] Integration run: CBOM finds a legacy dependency -> affected evidence -> renewal -> verifier.

1. ECDAT scans LeakTrace's own source and the CBOM is signed.
2. A policy puts an ILLUSTRATIVE deadline on ML-DSA-65 (not a NIST date, not a claim that it is weak).
3. inventory.affected picks the evidence that rests on it; the tree heads are anchored and pinned.
4. Only that evidence is renewed, under SLH-DSA-SHA2-256s.
5. After the deadline a separate check (renewal.uncovered + anchor.check_anchored) looks at every
   record, at the same archive without renewal, and at records backdated after the deadline.

The compromise is simulated by giving the attacker the old signing keys. Receipts are real
(signed, logged); documents and people are synthetic. Output: docs/paper/generated/integration_synthetic.md
Run: python scripts/integration_experiment.py [--records 200]
"""
import argparse
import copy
import json
from pathlib import Path

from ecdat.cbom import sign, to_cyclonedx, verify
from ecdat.scan import scan
from leaktrace.anchor import AnchorChain, check_anchored, renewal_content
from leaktrace.inventory import affected, depends_on, evidence_origin, policy, refs
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import DSA_VERIFIERS, MLDSASigner, SLHDSASigner
from leaktrace.receipts import issue, verify_signature
from leaktrace.renewal import plan_and_renew, uncovered
from leaktrace.witness import sign_tree_head

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "paper" / "generated" / "integration_synthetic.md"
ISSUED, PINNED, RENEWED, DEADLINE, CHECKED = 2026, 2027, 2029, 2030, 2035   # illustrative years


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=200)
    n = ap.parse_args().records
    cbom = to_cyclonedx(scan(ROOT / "src" / "leaktrace"), "leaktrace", timestamp="2026-12-22T00:00:00Z")
    auditor = MLDSASigner(seed=b"a" * 32)
    cbom_ok = verify(json.loads(json.dumps(cbom)), sign(cbom, auditor), auditor.public_key())

    old, new = MLDSASigner("ml-dsa-65", seed=b"o" * 32), MLDSASigner("ml-dsa-87", seed=b"n" * 32)
    log, chain, records, where = MerkleLog(), AnchorChain(), {}, {}
    heads = []
    for i in range(n):   # every fourth release was signed with the scheme that is being retired
        records[i] = issue(log, old if i % 4 == 0 else new, b"doc-%d" % (i % 10), b"session-%d" % i, ISSUED)
        if (i + 1) % 50 == 0 or i == n - 1:
            heads.append((chain.append(sth := sign_tree_head(log, new, ISSUED)), sth))
    for i, r in records.items():
        where[i] = next((pos, sth) for pos, sth in heads if r.log_index < sth.tree_size)
    pins = [chain.pin(w, PINNED) for w in ("w1", "w2", "w3")]

    risky = refs(cbom)["ml-dsa-65"]
    hit = affected(records, cbom, [risky])
    deadlines = policy(cbom, {r: 2090 for r in refs(cbom).values()} | {risky: DEADLINE})
    contents = {i: renewal_content(r, where[i][1]) for i, r in records.items()}
    deps = {i: depends_on(r) for i, r in records.items()}
    archive = {i: [evidence_origin(r, contents[i], ISSUED, cbom)] for i, r in records.items()}
    untouched = copy.deepcopy(archive)
    signer = SLHDSASigner(seeds=(b"a" * 32, b"b" * 32, b"c" * 32))
    res = plan_and_renew(archive, contents, deadlines, RENEWED, 1, signer, "SHA-384", evidence_deps=deps)

    def lapsed(a):
        return len(uncovered(a, contents, [CHECKED], deadlines, DSA_VERIFIERS, [signer.public_key()], deps))

    def anchored(r, pos, sth, proof):
        return check_anchored(r, sth, proof, chain.digests, pos, pins, DEADLINE, need=2) is None

    good = sum(anchored(r, *where[i], log.inclusion_proof(r.log_index, where[i][1].tree_size))
               for i, r in records.items())
    forged_signed = forged_accepted = 0
    for i in hit:   # after the deadline the attacker signs with the old keys and backdates
        flog = MerkleLog()
        fake = issue(flog, old, b"doc-0", b"framed-%d" % i, ISSUED)
        fsth = sign_tree_head(flog, new, ISSUED)
        pos = chain.append(fsth)
        forged_signed += verify_signature(fake, old.public_key())
        forged_accepted += anchored(fake, pos, fsth, [])

    rows = [("CBOM signature verifies", cbom_ok), ("Evidence records (signed, logged receipts)", n),
            ("Records resting on the at-risk component (from the CBOM map)", len(hit)),
            ("Records renewed", len(res.renewed)), ("SLH-DSA signatures made", res.signatures),
            ("Records not verifiable after the deadline, with renewal", lapsed(archive)),
            ("Records not verifiable after the deadline, without renewal", lapsed(untouched)),
            ("Genuine records with an anchor from before the deadline", good),
            ("Backdated records whose old signature verifies", forged_signed),
            ("Backdated records accepted by the anchor check", forged_accepted)]
    OUT.write_text("\n".join([
        "# [SYNTHETIC] Integration: inventory -> affected evidence -> renewal -> verification", "",
        f"Generated by `scripts/integration_experiment.py --records {n}`. Synthetic releases, an illustrative "
        f"deadline ({DEADLINE}) on ML-DSA-65 and a simulated key compromise. It shows that the parts work together; "
        "it is not a performance or security result, and ML-DSA-65 is not claimed to be weak.", "",
        "| Check | Value |", "|---|---|", *[f"| {k} | {v} |" for k, v in rows], ""]), encoding="utf-8")
    print(OUT.read_text(encoding="utf-8"))
    ok = (cbom_ok and set(res.renewed) == set(hit) and lapsed(archive) == 0 and lapsed(untouched) == len(hit)
          and good == n and forged_accepted == 0)
    print("ALL PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
