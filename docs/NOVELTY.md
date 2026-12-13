# LeakTrace – novelty position (v2, 3 Dec 2026)

v2 folds in an external adversarial novelty assessment that Keshav shared ("LeakTrace–ECDAT Research Novelty, Originality & Technical Validation", 3 Dec 2026). Its new sources were checked: the Wathīqa IETF draft (now at -02), the IEEE PKIA 2026 CBOM paper, and Chor et al., IEEE Trans. IT 2000.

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
- (b) a witness quorum assumption at release time (made precise in §5, W4).

**Construction idea (three parts, each needed for the property):**
1. **Hash-only binding.** At release, each recipient's codeword is bound by a hash commitment inside the witnessed Merkle log (already built: `src/leaktrace/merkle.py`, RFC 9162). Binding then rests only on the hash function's collision resistance, not on any public-key assumption. Signatures are used only to timestamp, never to bind. (See §5, W1: a hash is not automatically "quantum-safe"; the margin must be stated.)
2. **Pre-committed accusation.** The secret Tardos bias vector *p* and the accusation threshold are committed in the log **before the first copy is released**. At accusation time they are revealed, so any third party (a judge) can recompute every recipient's score. The distributor cannot tune *p* or the threshold after seeing the leaked copy. The proof target is that Tardos's false-accusation bound ε still holds against a **malicious accuser**, not just against colluding recipients.
   - Open design point: revealing *p* exposes it for later releases, so use one *p* per epoch.
3. **Evidence renewal.** Before the release-time signature scheme weakens, tree heads are re-signed with SLH-DSA (hash-based) and the renewal is logged, in the style of long-term timestamping (RFC 4998 Evidence Record Syntax; Meng & Chen 2021/2022). This keeps the **timeline** valid, i.e. that the commitment existed before the leak.

**Why this is more than integration:** it adds a new security definition (adaptive break of public-key primitives after release), a construction where every part is needed for that definition, a proof (or a reduction to hash collision resistance plus Tardos's bound), and a measurement of the cost of renewal and of verifiable accusation.

## 3. Honest limits (say these in the paper)
- **The distributor leaks a copy itself.** If the organisation embeds every watermark, it knows every copy and can leak recipient R's copy itself. The log stops the organisation from *changing* who got which codeword; it does not stop this attack.
  - Full protection needs client-side embedding (Bianchi–Piva 2014) built from post-quantum or hash-only primitives.
  - Decide one of two options: (i) scope v1 to a distributor that is trusted at release but malicious later, or (ii) make post-quantum client-side embedding the second contribution.
  - DECIDED (Keshav, 4 Dec 2026): option (ii), client-side embedding; option (i) rejected; escrow at most a later optional layer for accusation-time opening.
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
- **OpenAlex (title search, works from 1 Jun 2025), 14 Dec 2026 (nightly refresh):** "post-quantum traitor tracing transparency log witness" (6 results); "leak attribution fingerprint transparency log witness cosigning" (4 results). Titles only were read; none is on leak attribution with witnessed commitments, so none meets the kill criterion on its title. Google Scholar, IEEE Xplore and ACM DL were not searched (not reachable from the build environment). Candidate claim unchanged; this search does not show it is new.
- **OpenAlex (title search), 9 Dec 2026 (nightly refresh):** "post-quantum traitor tracing fingerprinting non-frameability"; "forward security leak attribution watermark accountability quantum". 20 results; titles only were read, and none meets the kill criterion on its title. One lead to read before any further claim: "Public Sealed Vault: Publicly Committed, Quorum-Unsealable Evidence from Inverted MultiPad" (Zenodo, 2026, doi:10.5281/zenodo.20791420, not peer-reviewed; quorum-opened committed evidence is close to the accusation-time opening design). Zenodo is not reachable from the build environment. This refresh does not show the claim is new: candidate claim unchanged.
- **Not done yet:**
  - full-text reading of Charpentier 2011, Kiayias 2015, Bianchi–Piva 2014 and Chen 2026, to confirm which assumptions each relies on (the observation in §2 is from titles and abstracts);
  - IACR ePrint, DBLP and a backward/forward citation chase from Pfitzmann–Schunter 1996 and Tardos 2008.
- **Kill criterion:** if any paper already defines accusation soundness after a later break of the public-key primitives, this claim is dropped and a new one is needed.

## 5. Corrections from the external assessment (v2)
**Closest competitor to add: Wathīqa.** "Post-Quantum Evidence Records with Algorithm Agility (Wathīqa Profile)", Alhemeiri, IETF individual Internet-Draft draft-alhemeiri-wathiqa-pqc-ers (-01 dated 6 Sep 2026; -02 now on Datatracker; experimental, not peer reviewed).
- What it does: builds on RFC 4998, chains signed attestations under different primitives with each link committing to the previous one, gives not-after evidence via transparency-log receipts and not-before evidence via a beacon hash chain, and supports offline verification.
- Consequence: **"evidence that survives a cryptographic break" is not new by itself.** LeakTrace's claim narrows to the **recipient-specific attribution chain**: (1) who was assigned which codeword, (2) who actually received the copy, and (3) a statistically bounded accusation from the leaked artefact. All three must stay non-frameable after the break. Wathīqa preserves the authenticity of *data*, not an *accusation*.

**Revised research question.** Can recipient-specific leak-attribution evidence stay sound and non-frameable after the legacy public-key primitives used at release are compromised, while keeping independently verifiable evidence that links recipient assignment, actual receipt and the leaked artefact?

**Split the property** (the v1 definition mixed these together):

| Property | Establishes | Does not establish alone |
|---|---|---|
| Assignment integrity | Codeword c was committed to recipient R before release | That R received it |
| Receipt integrity | R received / acknowledged this copy | That R leaked it |
| Attribution soundness | The leaked artefact supports a statistically bounded accusation under the stated model | Proof that a specific person acted |

**Weaknesses to fix before any proof:**
- **W1 – "hashes are quantum-safe" is too broad.** Generic quantum collision search (Brassard–Høyer–Tapp) is about 2^(n/3) in query complexity, so SHA-256 does not give 128-bit quantum collision security. Fix: state the quantum adversary model, the exact hash, output length and domain separation, and justify the parameters. Consider SHA-384/SHA3-384 for the binding commitments; the hash is already a parameter in merkle.py.
- **W2 – the renewal model is inconsistent.** v1 lets the adversary break "every public-key primitive" but renews with SLH-DSA, which is also a public-key signature (its security reduces to hash properties). Fix: a **bounded-compromise model**. Legacy classical schemes (and optionally lattice schemes) may be broken after a stated epoch. Hash functions and SLH-DSA are assumed to hold. The witness system is assumed as in W4. This is not a claim of security against arbitrary compromise.
- **W3 – re-signing does not prove historical time.** A new signature only proves a new record was signed. Fix: the original commitment must be **anchored by hash** into independent temporal evidence (witnessed tree heads, a hash-chained beacon) **before** the old primitive becomes insecure. The renewal then commits to that hash chain (RFC 4998 hash-tree renewal, as in Wathīqa). Define the trusted time, witness and renewal assumptions.
- **W4 – "honest minority of witnesses" is not precise.** Fix: n witnesses, k signatures needed per checkpoint, at most f Byzantine, with quorum intersection 2k − n > f. Also specify gossip/equivocation detection, availability and recovery.
- **W5 – Tardos attribution is probabilistic.** Fix: report false-positive and false-negative rates, detection probability, coalition bound, robustness to transformations and the inconclusive rate. Never word a statistical attribution as proof of a personal act.
- **The distributor leaks a copy itself (§3).** The assessment recommends investigating option (ii), client-side embedding, for the strong claim. Client-side embedding is prior art (Bianchi–Piva 2014), so the contribution would be combining it with the post-quantum evidence model without reopening framing attacks. Keshav still decides (i) or (ii).

**Positioning recommended by the assessment**
1. LeakTrace: forward non-frameability, with a formal game, a construction, a proof or reduction, and experiments. Target: IEEE TIFS if the formal result is substantial.
2. ECDAT: ground-truth-validated cryptographic discovery across source, binaries and containers. It overlaps with IBM CBOMkit and the IEEE PKIA 2026 AI-assisted PQC-CBOM framework, so the contribution is the evaluation (asset-level precision/recall/F1 with CBOMkit as the baseline), not CBOM generation.
3. Joining contribution: **inventory-driven evidence renewal.** ECDAT's signed CBOM finds a legacy dependency, a policy picks the evidence objects it affects, LeakTrace renews them, and an independent verifier checks the original release and the renewal chain.

Working title: *Evidence That Outlives Its Cryptography: Forward-Non-Frameable Leak Attribution and Inventory-Driven Evidence Renewal.*

**Experiments (from the assessment).**
- LeakTrace:
  - E1 log integrity
  - E2 witness equivocation
  - E3 **simulated** legacy-signature compromise (never claim a real quantum break)
  - E4 false accusation versus coalition size
  - E5 collusion and transformations
  - E6 renewal across migration
  - E7 latency
  - E8 scale at 1K / 10K / 100K / 1M records
- ECDAT:
  - E1 source
  - E2 binary
  - E3 container
  - E4 runtime
  - E5 obfuscation
  - E6 independent ground truth
  - E7 CBOM schema and semantic validity
  - E8 performance
- Plus one combined integration experiment.

Still true from v1: this is a candidate claim. The kill criterion in §4 also applies to Wathīqa and to anything found in the full-text reading.

## 6. Client-side embedding prior art (3 Dec 2026)
**Bianchi, Piva, Shullani, "Anticollusion solutions for asymmetric fingerprinting protocols based on client side embedding", EURASIP J. on Information Security 2015, art. 6, doi 10.1186/s13635-015-0023-y.** Publisher record checked by Keshav (Springer, 3 Dec 2026); DOI, title, authors and year also match OpenAlex W2166483402 (checked 3 Dec 2026). Content not yet read in full in this project.
- Consequence: client-side embedding + asymmetric fingerprinting + collusion resistance is **already published (2015)**. LeakTrace claims none of these elements. Its candidate claim stays the post-break attribution properties of §5 (assignment, receipt, attribution soundness after the legacy public-key break; witnessed hash commitments; evidence renewal).
- Age does not weaken it as prior art. What matters is the newer work that builds on it.

**Forward citations of Bianchi 2015 (OpenAlex, 19 citing works, 3 Dec 2026; titles and venues only, none read).** Closest works to read in full, most threatening first:
| Work | Why it may threaten the claim |
|---|---|
| Xiao, Zhang, Zhu, Hu, Cao, "FingerChain: … Introducing Asymmetric Fingerprinting Into Blockchain", IEEE TNSM 2023, doi 10.1109/tnsm.2023.3237685 | asymmetric fingerprinting with a public ledger: overlaps the witnessed-commitment part |
| Li, Du, Li, Yang, "Verifiable client-side watermarking … resisting malicious forgery and redistribution", JKSU-CIS 2026, doi 10.1007/s44443-026-00759-7 | verifiable client-side embedding against malicious parties |
| Xiao et al., "Client-Side Embedding of Screen-Shooting Resilient Image Watermarking", IEEE TIFS 2024, doi 10.1109/tifs.2024.3397043 | current client-side embedding in the target journal |
| Xiao et al., "Preview Helps Selection: Previewable Image Watermarking With Client-Side Embedding", IEEE TDSC 2025, doi 10.1109/tdsc.2025.3543416 | current client-side embedding in the alternate journal |
| Xiao et al., "FairCMS: Cloud Media Sharing With Fair Copyright Protection", IEEE TCSS 2024, doi 10.1109/tcss.2024.3374452 | fairness against a malicious cloud/distributor |
| Wang, Xie, Gupta, "A Study on the Collusion Security of LUT-Based Client-Side Watermark Embedding", IEEE Access 2018, doi 10.1109/access.2018.2802928 | collusion security of the embedding LeakTrace would use |
| Frattolillo 2017/2019/2021/2023/2024; Megías, Kuribayashi, Qureshi survey (Computers 2020, doi 10.3390/computers9020026) | protocol surveys; check for any post-break or long-term-evidence notion |

- The §2 observation ("every protocol rests on public-key assumptions that fail later") has **not** been checked against these 2018–2026 papers. Kill criterion (§4) applies to each.
- These titles are search results, not readings. The independent audit must read them in full; this file does not validate the claim.
