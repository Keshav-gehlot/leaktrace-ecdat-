# LeakTrace – novelty position (3 Dec 2026)

Status: **candidate claim, not a proven novelty.** A search can show that something *was* done; it can never show that nothing was. This claim must survive a systematic review and an adversarial internal review before it goes into the paper.

## 1. What the prior-art check removed from the old gap statement
The old gap statement claimed a combination of features. Two of them are already published:

| Old claim | Already done by | Consequence |
|---|---|---|
| Key release only when logged proofs verify | Ryan, "Making Decryption Accountable" (SPW 2017, doi 10.1007/978-3-319-71075-4_11); Li, …, Ryan, "Accountable Decryption Made Formal and Practical" (IEEE TIFS 2024, doi 10.1109/TIFS.2024.3515808) | Proof-gated key release is a **building block we cite**, not our novelty |
| Watermark bound to a logged commitment | Frattolillo, blockchain watermarking protocols (Applied Sciences 2020/2021, Future Internet 2024/2025); Chen et al., "Blockchain-Based Copyright Accountability with Encrypted Watermark Commitments" (MLMC 2026, doi 10.1109/MLMC69743.2026.11686827) | Logging a watermark commitment is **not new** |
| Tardos codes with protection against a framing distributor | Charpentier, Fontaine, Furon, Cox (IH 2011, doi 10.1007/978-3-642-24178-9_4); Kiayias et al. (CT-RSA 2015, doi 10.1007/978-3-319-16715-2_25); Pfitzmann–Schunter 1996, Pfitzmann–Waidner CCS 1997; Bianchi–Piva TIFS 2014 | Asymmetric (non-frameable) Tardos fingerprinting **exists** |
| Post-quantum signed receipts / tamper-evident logs | Bailey 2026 (ArchivioMD preprint); Fugkeaw et al. 2026 (IEEE TCC) | **Not new** on its own |

"Combining known pieces" alone will be rejected at a Q1/Q2 venue as an engineering integration. LeakTrace needs one property that none of these papers has, defined formally and proved.

## 2. Candidate novelty: leak attribution that stays valid after its cryptography is broken
**Observation.** Every asymmetric or buyer–seller fingerprinting protocol found in the search makes non-frameability rest on **public-key assumptions**: homomorphic encryption (Paillier/ElGamal), oblivious transfer, zero-knowledge proofs over discrete log or RSA groups, or blockchain signatures (ECDSA). Leak cases go to court years later. Once a quantum computer, or any later cryptanalysis, breaks those assumptions, an accuser can forge the old protocol transcript. The accusation evidence then stops proving anything. In the papers checked, nobody defines or achieves **soundness of a traitor accusation after the public-key primitives used at release time are broken.**

**Proposed property: forward non-frameability (working name).** An accusation against recipient R that verifies at any later time T must imply that R really received the copy that leaked. This must hold even if, after release, the adversary (including the distributor) can break every public-key primitive used. It may rely only on:
- (a) collision resistance of the hash function, and
- (b) an honest minority of witnesses at release time.

**Construction idea (three parts, each needed for the property):**
1. **Hash-only binding.** At release, each recipient's codeword is bound by a hash commitment inside the witnessed Merkle log (already built: `src/leaktrace/merkle.py`, RFC 9162). Binding then rests only on the hash, which is quantum-safe; signatures are used only to timestamp, never to bind.
2. **Pre-committed accusation.** The secret Tardos bias vector *p* and the accusation threshold are committed in the log **before the first copy is released**. At accusation time they are revealed, so any third party (a judge) can recompute every recipient's score. The distributor cannot tune *p* or the threshold after seeing the leaked copy. The proof target is that Tardos's false-accusation bound ε still holds against a **malicious accuser**, not just against colluding recipients.
   - Open design point: revealing *p* exposes it for later releases, so use one *p* per epoch.
3. **Evidence renewal.** Before the release-time signature scheme weakens, tree heads are re-signed with SLH-DSA (hash-based) and the renewal is logged, in the style of long-term timestamping (RFC 4998 Evidence Record Syntax; Meng & Chen 2021/2022). This keeps the **timeline** valid, i.e. that the commitment existed before the leak.

**Why this is more than integration:** it adds a new security definition (adaptive break of public-key primitives after release), a construction where every part is needed for that definition, a proof (or a reduction to hash collision resistance plus Tardos's bound), and a measurement of the cost of renewal and of verifiable accusation.

## 3. Honest limits (say these in the paper)
- **The distributor leaks a copy itself.** If the organisation embeds every watermark, it knows every copy and can leak recipient R's copy itself. The log stops the organisation from *changing* who got which codeword; it does not stop this attack.
  - Full protection needs client-side embedding (Bianchi–Piva 2014) built from post-quantum or hash-only primitives.
  - Decide one of two options: (i) scope v1 to a distributor that is trusted at release but malicious later, or (ii) make post-quantum client-side embedding the second contribution.
  - BLOCKED: needs Keshav – choose (i) or (ii).
- **Watermark robustness** (whether the mark survives copying, editing or re-formatting) is a separate signal-processing question and is not the novelty. The decoder answers "inconclusive" when the evidence is weak.
- Long-term timestamping and renewal is known prior art. What is new is applying it to *accusation* evidence and stating the security definition around it.

## 4. Searches behind this file
- **OpenAlex (title search), 3 Dec 2026:**
  - accountable decryption transparency log
  - Making decryption accountable
  - buyer-seller watermarking protocol blockchain
  - asymmetric fingerprinting
  - publicly verifiable traitor tracing fingerprinting accusation
  - post-quantum asymmetric fingerprinting
  - long-term verifiable evidence archive timestamp renewal
  - everlasting security fingerprinting traitor tracing
  - Tardos code accusation verifiable judge commitment
  - lattice-based traitor tracing quantum
- **Web (Firecrawl), 3 Dec 2026:** Tardos + transparency/Merkle + non-frameability + post-quantum (0 results); quantum risk to leak-attribution evidence (only industry blogs, no papers).
- **Not done yet:**
  - full-text reading of Charpentier 2011, Kiayias 2015, Bianchi–Piva 2014 and Chen 2026, to confirm which assumptions each relies on (the observation in §2 is from titles and abstracts);
  - IACR ePrint, DBLP and a backward/forward citation chase from Pfitzmann–Schunter 1996 and Tardos 2008.
- **Kill criterion:** if any paper already defines accusation soundness after a later break of the public-key primitives, this claim is dropped and a new one is needed.
