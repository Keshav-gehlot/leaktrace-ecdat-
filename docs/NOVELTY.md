# LeakTrace – novelty position (v6, 24 Dec 2026; v5 24 Dec 2026; v4 22 Dec 2026; v3 20 Dec 2026; v2 3 Dec 2026)

**Read §10 first** (the wide search of 24 Dec 2026 and the candidate that came out of it: counted comparisons), **then §9** (Keshav's direction: who leaked it, where is it, take it down) **and §8:** it corrects §5 W1, §6 and §7 and narrows both parts.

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

**Correction (21 Dec 2026, prior-art search for embedding direction 4; docs/paper/EMBEDDING_PROTOCOL.md):** the observation above is false as written. Unconditionally secure asymmetric traceability is published: Kurosawa–Desmedt, EUROCRYPT 1998 (not yet read; known from a survey), and Safavi-Naini & Wang, COCOON 2000 / Y. Wang, PhD thesis, Univ. Wollongong 2001 (ch. 4 read). There, non-framing needs no computational assumption because a **trusted arbiter** completes the embedding and arbitrates. What still holds, on the schemes read: those *without* a fully trusted arbiter at release (Pfitzmann–Schunter line, Charpentier 2011, Bianchi–Piva 2014/2015) rest on public-key assumptions. Kill-criterion check, our reading only: Wang's definition is unconditional non-framing with a trusted arbiter, not accusation soundness after a later break with no trusted party, so the criterion is not met literally; but the claim must be narrowed to the no-trusted-arbiter setting and must cite both works. The paper's abstract (leaktrace.tex line 27) and introduction (line 36) say the same unqualified thing and need Keshav's decision on wording. Candidate claim: narrowed, not dropped.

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
- **OpenAlex (search, 2021+), 21 Dec 2026 (nightly refresh):** "post-quantum buyer-seller watermarking"; "quantum-resistant asymmetric fingerprinting"; "lattice-based asymmetric fingerprinting protocol"; "everlasting security fingerprinting traitor tracing". 24 results, titles only; none meets the kill criterion on its title. Closest title: "Collusion-Resistant Quantum Secure Key Leasing Beyond Decryption" (2026, doi:10.1007/978-3-032-25291-3_20), a different problem (quantum key leasing), not read. Blocked: Google Scholar, IEEE Xplore, ACM DL (not reachable). Candidate claim unchanged.
- **OpenAlex (full-text search, 20 queries) + IACR ePrint (5 queries), 21 Dec 2026 (embedding direction 4):** listed in docs/paper/EMBEDDING_PROTOCOL.md. Found unconditionally secure asymmetric traceability with a trusted arbiter (Kurosawa–Desmedt 1998; Safavi-Naini & Wang 2000; Wang thesis 2001), which corrects the §2 observation (see the correction under §2); a lattice-based joint fingerprinting and decryption scheme (Xu, ePrint 2010/247); honest-majority MPC watermarking of LLM output (PrivMark 2026). None computes a recipient's fingerprinted decryption key among several parties with information-theoretic hiding. Not searched: Google Scholar, IEEE Xplore, ACM DL, DBLP.
- **OpenAlex (search, all years), 24 Dec 2026 (nightly refresh):** "forward non-frameability leak attribution after cryptographic break" (8 results); "cryptographic inventory driven evidence record renewal post-quantum archive timestamp" (8 results). Titles only. Nothing on either claim by title; W7219803192 "Post-Quantum Digital Archival Authentication System" (Pasupuleti, 2026, doi 10.62311/nesx/rb-94sep-978-81-17475-06-5) is close to part B and should be read. Google Scholar, IEEE Xplore, ACM DL, ePrint and DBLP not searched tonight. This does not show novelty.
- **Context found the same night (affects the assumptions, not the claim):** a quantum algorithm against structured lattice problems was published on 30 Nov 2026; a preprint about it (Nájera Ramírez, doi 10.5281/zenodo.25165947, abstract read, not peer reviewed) calls it asymptotic and useless at the parameters in use. NIST, 3 Dec 2026 (statement read in full, https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security): "remains confident in the security of our post-quantum cryptography standards", and will publish a more aggressive deprecation timeline. **28 Dec 2026: the original was read in parts** (entry in section 11.3). ML-DSA-87 and ML-KEM-1024 stay (Keshav's decision, 20 Dec 2026); renewal with hash-based SLH-DSA does not rest on lattices.
- **NIST IR 8547 is final (October 2026):** https://csrc.nist.gov/pubs/ir/8547/final. The nightly run saw only a search excerpt; the report's end dates were read on 22 Dec 2026 and are in `src/ecdat/nist.py`. The deadlines of the synthetic renewal experiment stay illustrative. The 3 Dec statement says that NIST "will soon release a revised and more aggressive deprecation timeline", so check for a revision before citing dates.
- **Not done yet:**
  - full-text reading of Kiayias 2015 and Chen 2026, to confirm which assumptions each relies on (21 Dec 2026: Charpentier 2011 read in full and Bianchi–Piva 2014 read to the end of its security and scalability sections; both protect the buyer's fingerprint in the release transcript only with Paillier, discrete-log or RSA primitives, which confirms the §2 observation for these two; details and read depth in docs/paper/EMBEDDING_PROTOCOL.md). **Credit:** Charpentier et al. already commit the material that fixes the Tardos bias vector in a write-once public directory before codewords are drawn, and a judge recomputes scores from it; construction part 2 (pre-committed accusation) is therefore *not* new by itself and the paper now cites them for it;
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
  - Code fixed 21 Dec 2026: the log (and every receipt, witness and gate check) defaults to SHA-384 (`merkle.DEFAULT_HASHER`), matching the paper's "Quantum margin" paragraph; SHA-256 stays selectable for RFC 9162 interoperability. Key IDs (`receipts.key_id`) followed the same day and are SHA-384 too. SHA3-384 was not chosen (no reason it is needed over SHA-384; stated, not proved). The parameter count `2^128` in the paper is a query count under the BHT model and is still [CN] there.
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
**Bianchi, Piva, Shullani, "Anticollusion solutions for asymmetric fingerprinting protocols based on client side embedding", EURASIP J. on Information Security 2015, art. 6, doi 10.1186/s13635-015-0023-y.** Publisher record checked by Keshav (Springer, 3 Dec 2026); DOI, title, authors and year also match OpenAlex W2166483402 (checked 3 Dec 2026). Read on 21 Dec 2026: sections 1–3 and 6 in full, 4–5 skimmed (docs/paper/EMBEDDING_PROTOCOL.md).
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

## 7. v3 (20 Dec 2026): one claim, two parts, aligned with the Review 0 deck

The Review 0 deck (team, Nov 2026) lists six gaps. G1–G3 (marks are not evidence; collusion under recapture; logs need trust) are covered by §2. G4–G6 (single-layer crypto discovery; "found" is not "executed"; evidence ages and nothing links a crypto inventory to evidence renewal) were not in this file. v3 states how ECDAT's side contributes to the claim, so that the paper is one contribution, not two projects stapled together.

Status: **candidate claim, not a proven novelty.** Nothing below was read in full.

### 7.1 The claim, stated once
**Primary (part A, unchanged):** forward non-frameability of the recipient-specific attribution chain (§2): an accusation that verifies at time T implies the accused really received the leaked copy, even if every public-key primitive used at release is broken after release.

**Secondary (part B, new):** *inventory-driven, dependency-aware evidence renewal.* Part A assumes that the timeline (the commitment existed before the leak) is re-anchored **before** the release-time signature scheme breaks (§2, step 3; W3). Today that is a scheduling assumption nobody enforces. Part B makes it a checked property:
- every evidence record (receipt, signed tree head, cosignature, wrapped key) records which algorithms it depends on, as CycloneDX CBOM component references produced by ECDAT;
- each algorithm carries a deadline (the end dates of the final NIST IR 8547, October 2026, doi 10.6028/NIST.IR.8547, are in `src/ecdat/nist.py` since 22 Dec 2026);
- a renewal planner re-anchors **only** the records that depend on an at-risk algorithm, under hash-based SLH-DSA, keeping the previous record hash (RFC 4998-style chain), before that algorithm's deadline minus a margin.

**Measurable property (deadline soundness, working name):** for every record e and every algorithm a that e depends on, e has a renewal under algorithms not in the at-risk set, logged before deadline(a) − margin. Measured against scheduled whole-archive renewal (RFC 4998 practice): records renewed, signatures computed, verification cost, and the number of records left uncovered at each deadline (target 0).

**Why part B belongs in the same paper:** without it, part A's guarantee silently expires the day the release-time scheme breaks. ECDAT is the component that tells LeakTrace *which* evidence is about to lose its timeline. That coupling is the answer to "these are two unrelated tools".

### 7.2 Strongest rejection argument, and the answer
- **Reviewer:** "Renewal is RFC 4998; inventories are CycloneDX CBOM; joining them is integration work."
- **Answer:** the contribution is the property, not the join: part A's security definition is conditional on a timeline assumption, and part B is the mechanism plus an invariant (deadline soundness) that a test and an independent verifier can check. If part B's measured result is only "it works", the paper must present it as an engineering section, not as a contribution. Part A stays the headline either way.

### 7.3 Prior work checked for part B (20 Dec 2026)
| Work | Read | What it does | Meets part B's kill criterion? |
|---|---|---|---|
| Dilly & Martina, "A Post-Quantum Evidence Layer for Incremental Migration of Legacy Digital Signature Systems", SBSeg 2026, doi 10.5753/sbseg.2026.27116 | abstract-only | Commits a document digest, its classical signature, validation material and policy under a Merkle root protected by a post-quantum timestamp, before classical compromise; ML-DSA and SLH-DSA tokens measured | No, on the abstract: no inventory or dependency map drives which evidence is renewed or when. **Closest work; read in full and cite.** It also states the limit we share: evidence captured too late cannot be repaired |
| Jenkins Bey, "Operational Dependency: What Cryptographic Inventories Omit", Zenodo 2026 (v1.1, 27 Aug 2026), doi 10.5281/zenodo.22086989, not peer-reviewed | abstract-only | Argues CBOMs record what an asset is, not the services it depends on; six dependency classes | No: no link from inventory to evidence renewal. Useful framing for G4/G5 |
| Mitra, "CATALOGA … CBOMs … PQC Migration", SSRN 2026, doi 10.2139/ssrn.7568779 | title only | CBOM minimum elements | Unknown |
| Herzinger et al., "Supporting Cryptographic Migration with an IT Infrastructure Digital Twin", MAgiCS 2026, doi 10.1007/978-3-032-28946-9_3 | title only | Migration planning over a dependency model | Unknown: **read**, closest on the planning side |
| "Provably Complete Post-Quantum Migration for SMEs: A Risk-Ordered, Dependency-Safe Framework", Zenodo 2026, doi 10.5281/zenodo.24813747 | title only | Dependency-ordered migration | Unknown: read |
| Long Meng, "Long-Term Cryptographic Renewal in Time-Stamping Services and Blockchains" (Surrey thesis); Geihs 2018 thesis | title only | Renewal security for timestamps and archives | Background for the renewal chain; not inventory-driven on the titles |
| Hasan et al., IEEE Access 2024, doi 10.1109/access.2024.3360412 | title only | Security dependency analysis | Unknown |

**Kill criterion for part B:** a paper that maps entries of a cryptographic inventory (CBOM or equivalent) to the signed evidence records that depend on them and schedules those records' renewal by algorithm deadline. If one exists, part B becomes a cited building block and the paper rests on part A alone.

### 7.4 Searches behind 7.3
```
Query: "cryptographic bill of materials evidence renewal"; "cryptographic inventory triggered re-signing long-term archive"; "evidence record renewal post-quantum algorithm agility"; "crypto-agility dependency graph migration deadline"; "long-term integrity digital signatures renewal quantum"; "screen-shooting watermark transparency log receipt attribution"
Date: 2026-12-20 (OpenAlex title search via the research-desk lookup tool)
Opened: abstracts of Dilly & Martina 2026 (sol.sbc.org.br) and Jenkins Bey 2026 (zenodo.org); other hits titles only
Blocked: Google Scholar, IEEE Xplore, ACM DL (not reachable from the build environment); IACR ePrint and DBLP not searched
Stopped: no
Conclusion: no title or abstract opened meets part B's kill criterion; this does not show part B is new.
```

### 7.4b Status of part B (20 Dec 2026)
Algorithm, verifier, tests and a [SYNTHETIC] comparison exist: docs/paper/RENEWAL_ALGORITHM.md. The soundness statement there is a proof sketch (status: conjectured). The original element we can point to is narrow: choosing the renewal kind per record from the dependency inventory, tracking the open hash deadline across the whole chain, and the checkable deadline-soundness invariant. Batching and both renewal kinds are RFC 4998.

### 7.5 What has to happen before part B goes into the paper
1. Read Dilly & Martina 2026, Herzinger et al. 2026 and the Wathīqa draft (-02) in full; record assumptions and whether any is inventory-driven.
2. Build the evidence-dependency map and the deadline-driven planner (AUTOPILOT queue) with a failing test for a record left uncovered at a deadline.
3. Run the cost comparison against scheduled whole-archive renewal on a synthetic archive, stamped [SYNTHETIC] until real data exists.
4. Wording stays "candidate" and "within the searches listed" in every file that ships (paper, README, slides).

## 8. v4 (22 Dec 2026): what an internal check changed

An in-project AI reading and code audit, not an outside review. Status of both parts: **still candidates, both narrower than in v3.**

### 8.1 Part A
- **Receipts.** The paper said the recipient's key signs each receipt; the code had the distributor sign and named no recipient. A distributor could therefore write receipts in anybody's name. Receipts can now carry the recipient's own signature, and the gate and the judge require it (`receipts.py`, `gate.py`, `accusation.py`). The central server still issues receipts without one, because its users hold no signing key: those support an investigation lead and must not be used to accuse.
- **Wrong person.** The chance of naming an innocent recipient now has an upper bound that anyone can recompute from the committed parameters, whatever the coalition, the mixing strategy, the noise or the distributor's choice of p (docs/paper/EMBEDDING_PROTOCOL.md, "Bound on naming the wrong person"). It is the standard Chernoff argument: **not a novelty claim.** None of the six watermarking papers in the project's reading set reports this figure or analyses framing or collusion, on the extracted text we could read.
- **Embedding.** Direction 5 is a complete candidate protocol for a malicious distributor whose hiding does not rest on public-key cryptography. Its parts are known (dealt oblivious transfer, Tardos codes, hash commitments) and LIME (Backes et al., IEEE TDSC 2015) and Kurosawa–Desmedt 1998 are close. What could still be claimed, if a cryptographer agrees: a definition of accusation soundness after a later break, and a construction that meets it with at most f bad dealers instead of one trusted arbiter.
- **What limits part A now is the mark, not only the cryptography.** The design needs about a thousand to several thousand marked positions. In simulation [SYNTHETIC] a full page of text carries 1,403 readable letter shifts: enough for two leakers on about one page, and with one dishonest dealer as well on 2.2 to 4.4 pages (EMBEDDING_PROTOCOL.md, direction 5). No real photo or print is measured yet, and retyping the text removes the mark. Until then part A is a protocol and a bound, not a working leak-attribution system.

### 8.2 Part B
**The idea itself is public.** DeployOpen's guidance pages (undated, retrieved 20 Dec 2026) say: "Operators should inventory which hash and signature algorithms each archived record depends on, and schedule renewals before those algorithms reach end of acceptable use"; a sister page separates timestamp renewal from rehashing. A Vista Security blog post (6 Nov 2026) gives similar advice. These are web pages, not papers, and give no algorithm, proof or measurement, so the kill criterion of §7.3 ("a paper that …") is not met to the letter. We do not rely on that: **"inventory-driven renewal" is not claimed as an idea any more.** What is left to claim is the mechanism (renewal kind per record, open hash deadlines followed across the chain, dependencies bound into the chain), a proof of deadline soundness, and measurements.
- https://deployopen.com/post-quantum/readiness/e-signature-and-document-signing/long-term-signature-validation/public-key-dependencies
- https://deployopen.com/post-quantum/use-cases/data-protection/long-lived-signatures/migration

**The verifier had a hole.** An expired, never renewed record passed once its dependency label was removed. Fixed: dependencies are inside the hashed origin link and are compared with the ones recomputed from the record. Results produced before the fix are unchanged by it (same table on re-running), because the experiment never tampered with labels.

**Does the inventory earn its place?** `scripts/planner_baselines.py` compares the inventory planner with one that reads only what each receipt says about itself ([SYNTHETIC], docs/paper/generated/planner_baselines_synthetic.md):

| At-risk component | Records resting on it (of 200) | Lost by the record-only planner | Lost with a fixed table added | Lost by the inventory planner |
|---|---|---|---|---|
| ML-DSA-65 | 50 | 0 | 0 | 0 |
| ML-DSA-87 | 150 | 0 | 0 | 0 |
| SHA-384 | 200 | 0 | 0 | 0 |
| SHAKE-256 (inside ML-DSA) | 200 | **200** | 0 | 0 |

- For every algorithm a receipt names, **the two tie.** A CBOM is not needed for those.
- The inventory wins only for a primitive *inside* a scheme, and refuses, instead of staying silent, when the scanner missed something.
- **That win does not come from scanning.** It comes from the table of what each scheme is built on (`ecdat.cbom.CONSTITUENTS`). A record-only planner given the same table, without any scan, also loses nothing (fourth column). SHAKE-256 is an example for the mechanism, not a prediction that it weakens.
- So the measured case for joining ECDAT to renewal is thin today. To make it, part B needs evidence whose records do **not** name what they rest on (older formats, third-party archives, keys wrapped by a service), and an archive where that happens for real. If none is found, part B should be presented as an engineering section, as §7.2 already says.

**Against a fair schedule the gain is small (25 Dec 2026, [SYNTHETIC]).** The first comparison set the planner against schedules that ignore the end dates. A schedule that knows the dates but not the records (renew everything in the year before each date) also loses no record and needs the same 3 signatures; the planner makes 512 renewals where it makes 812 (1.6 times as many), and the share depends on the mix of algorithms we made up. This weakens part B further: the inventory saves work, it does not add protection here. The paper's Section IX-A now says so.

### 8.3 New leads, not yet read in full
| Work | Read | Why |
|---|---|---|
| "Cryptographic Migration with Implicit Dependencies", ACM 2026, doi 10.1145/3839338.3857243 | abstract | Dependencies nobody declares: the same gap as the SHAKE row above |
| "A Formal Model and Lower-Bound Intuition for Cryptographic Migration", MAgiCS 2026 | title | Formal model of migration order |
| "The Anatomy of Cryptography Bills of Materials", MAgiCS 2026, doi 10.1007/978-3-032-28946-9_1 | extracts | Describes CycloneDX `dependsOn` between a scheme and its primitives, which our CBOM now uses |
| Herzinger et al., MAgiCS 2026, doi 10.1007/978-3-032-28946-9_3 | long extracts | Models cryptography in network traffic; nothing on archived evidence seen in the extracts |
| Wathīqa draft -02 (29 Oct 2026) | not read | -01 puts operational renewal policy out of scope and requires one |
| Dilly & Martina, SBSeg 2026 | abstract | Still the closest paper for part B |

Citation metadata of these was not checked against OpenAlex (not reachable from the build environment on 22 Dec 2026).

## 9. v5 (24 Dec 2026): who leaked it, where is it, take it down

Keshav's direction: the main point of LeakTrace is to find out who leaked a document, find it wherever it was uploaded, and get it removed. This section
puts that goal first and says which part of it can be claimed. Status: **candidates only.** An AI reading of public pages and extracts, no outside review.

### 9.1 The goal is a product goal, not a claim
Marking each copy, searching the web, sending takedown notices and reading the mark in what was found is sold today (docs/COMPETITORS.md: LeakRemover for photos,
DoveRunner for video). For documents each half is sold: marks by EchoMark, TraceReceipt, Imatag and Markedfile; search with takedown by ReliaQuest, CybelAngel, Group-IB and CloudSEK. We
found nobody who joins the halves, and joining them would be no contribution. **"Signed receipts anyone can verify" is sold as well (TraceReceipt, since November 2026).** They prove that the
service produced the verdict, not that the verdict is right. Patents cover parts of it (US 11,350,147 B2 and others). A paper that claims
"we trace, find and remove leaked documents" would be rejected. It must claim **how sure, and for whom, each answer is.**

### 9.2 The question, put the user's way
*Who received the copy that leaked, where is it now, and how does it get removed, so that somebody who trusts neither us nor our server can check each answer?*

| Step | What an outsider can check | Basis | Status |
|---|---|---|---|
| Who | the copy was made for this person, by a rule fixed before release, and they signed for it; later breaks of public-key methods do not matter | candidate A (§2, §7.1, §8.1) | main proof open; personal copies are a prototype |
| Where | the page, as it was when it was read, is in the log | logging what was found is known practice | built, not claimed |
| Remove | the site itself checks that text on its page was registered earlier, and learns nothing else about the document | **candidate C (new)** | built; not reviewed |
| For years | the evidence is renewed before its algorithms end | candidate B (§7.1, §8.2) | very thin, see §8.2 and §9.6 |

### 9.3 Candidate C: a removal request the site can check
**Property.** From a request and the public page alone, and with the keys of witnesses it chose, a site can verify that a passage of its page belongs to one
document registered no later than time *t*. The proof works for partial and reformatted copies. It opens only fingerprints of text that is already on the page, so
the site learns the size of the document and nothing more about its text, title or recipients.

**Mechanism** (`takedown.py`, `notice.py`): winnowed fingerprints; a salted hash tree over them, ordered by the salts; its root in the witnessed log; one multi-proof for
the fingerprints on the page; each witness signs the time of its own clock, and the *k*-th earliest counts, so fewer than *k* dishonest ones cannot move it earlier.

**Known parts, cited and not claimed:** winnowing (Schleimer et al., SIGMOD 2003), Merkle trees and multi-proofs, salted hashes for selective disclosure, trusted timestamps,
transparency logs with witnesses.

| Closest | What it does | Difference, as far as it was read |
|---|---|---|
| "Zk-SNARK for String Match", arXiv 2505.13964 (2025), long extracts | proves that a private string stands in a public text without showing it | no registration and no time, exact strings, 1 min 48 s for a proof; says nothing about removal requests |
| Timestamps attached to DMCA notices (KOHZA/InstantIP; ChainLetter; draft-tempobono-protectchain-00) | a whole file had this hash at this time | a changed or partial copy has another hash, and to show the link the original must be shown |
| Private plagiarism search (S.A.V.E., arXiv 2201.00696), extracts | finds matches without showing the text | search, not evidence for a third party with a date |
| Reef, USENIX Security 2024, abstract | proofs about patterns in committed documents | general and heavier; not read in full |

**Measured** (`scripts/notice_experiment.py`; public English texts, simulated changes): see docs/COMPETITORS.md §5.

**Honest limits**
- The parts are known and the construction is simple. A reviewer may call it an application of selective disclosure. What could carry a paper is the definition (what a site
  may conclude, against a sender who registers other people's texts), a proof of it, and a study with people who handle such requests.
- **A sender can register a document full of other people's texts.** The size limit makes that useless in the cases tried (best agreement 66%, 80% needed). That is a
  measurement on 12 pages, not a proof.
- It shows earlier registration, not ownership and not who uploaded the page.
- It needs witnesses the site trusts. None exists today.

**Kill criterion for C:** a paper or service that lets a host check, for a changed or partial copy and without seeing the document, that its text was registered earlier.

### 9.4 Recommendation (Keshav decides)
1. Tell the story in the order who, where, remove. That is what people understand, and COMPETITORS.md shows the gaps.
2. Keep **A** as the scientific headline: it is the only part with a property that no paper found so far defines.
3. Add **C** as the second contribution. It belongs to the goal and does not depend on a real archive, as B does.
4. **B stays an objective of the project** (O6, and half of the title; the team's problem statement asks for evidence that "stays trustworthy as cryptographic algorithms age"). In the *paper* it
   belongs in an engineering section, compared with RFC 5698 and ETSI TS 119 511, unless an archive turns up whose records do not name their algorithms (§8.2, §9.6).
5. The title stays until Keshav changes it. One that would fit: "Who Leaked It, and Can Anyone Check? Verifiable Attribution and Takedown of Leaked Documents".

### 9.5 Searches behind 9.3 (24 Dec 2026)
Web and paper searches on: proof of earlier registration in takedown notices, private string or document match with a public proof, abuse of DMCA notices, partial or
redacted document timestamps, commercial document watermarking with web search. Not searched: patent databases in full, IEEE Xplore and ACM full texts. The next step
before any claim is a systematic search with library access.

### 9.6 The team's six gaps, checked against the market (24 Dec 2026)
Full table with wording to use: docs/PROJECT_STATEMENT.md. What changes for the claims:

| Gap (Review 0 deck) | Finding | Consequence |
|---|---|---|
| G1 marks are not evidence | TraceReceipt sells signed receipts for a trace (Ed25519, offline check, optional RFC 3161 timestamp). By its own whitepaper a receipt proves "that our service produced this verdict" | A's claim must say **what** is checkable: rule fixed before release, receipt by the person, no single party that can make up a match. "Verifiable" alone is taken |
| G2 collusion under recapture | Chen, Liao, Wu, Fang, Wu, "Screen-Conditioned Watermarking Against Multi-Screen Collusion Attacks", arXiv 2607.23553 (July 2026), long extracts: collusion of up to 100 captured screens, pictures, bit accuracy measured, no bound on naming an innocent | "Screen-shooting watermarks ignore collusion" is no longer true. What was not found: a proven bound for **text** under collusion **and** recapture. We have the bound, but not the recapture on real photos |
| G4 single-layer discovery | IBM Quantum Safe Explorer, CBOMkit, Keyfactor AgileSec, Binarly, AQtive Guard and others cover source, binaries, containers and CBOM between them | Not a gap. ECDAT claims no novelty (unchanged) |
| G5 found is not executed | CBOMkit-theia rates how likely Java cryptography can run; DynamicCBOM traces OpenSSL calls at run time | Not a gap for us: ECDAT separates "calls" from "contains" and never observes a run |
| G6 evidence ages | **RFC 5698 (2009):** list of algorithms with end dates, made for renewing archived signatures; Appendix A.1 (3) demands that the algorithms of each link were suitable when the next link was issued. **ETSI TS 119 511 V1.2.1** (2025-10), OVR-7.14 and 7.15: monitor every algorithm used, augment the evidence before it can no longer be used. **BSI TR-03125** M.3 §5.3: monitor validity periods, policy file by DSSC; renewal "must usually be initiated by an administrator" | **The strongest finding against B so far.** Checking that no deadline was missed is RFC 5698's rule for each record. "Deadline soundness" is not claimed as a new property any more |

**What is left of B:** (1) algorithms a record does *not* name, because they sit inside another one or in the software that made it; (2) labels bound into the chain so that a removed one is noticed; (3) one
planner for records of different kinds (receipts, tree heads, cosignatures, wrapped keys). (1) needs a real archive (§8.2). (2) and (3) are engineering. The kill criterion of §7.3 asks for a cryptographic *inventory*; an algorithm
catalogue is not one, so it is not met to the letter. We do not rely on that.

**RFC 5698 Appendix A.1 against `renewal.verify_chain`, rule by rule**

| RFC 5698, A.1 | Ours |
|---|---|
| 1, 2: algorithms of a link suitable when it was made | follows from the next two: a link made with an expired algorithm is refused as soon as it has to carry the record |
| 3: algorithms of the link before still suitable when the next one is made | the same rule: `link.created >= trusted_until(prev)` is refused |
| 4: algorithms of the last link suitable now | the same rule |
| not in the RFC | the record's **own** algorithms and those inside them count from the start (`evidence_deps`), are recomputed from the record, and are bound into the first link, so a removed label is refused |
| not in A.1 (RFC 4998 describes it) | an expired hash needs a rehash made in time, also if a later timestamp exists |

So "deadline soundness" is the RFC's rule plus the record's own dependencies. The paper says that now.

**Not done:** ETSI TS 119 511 and TR-03125 were read in extracts. Products that implement them were not studied.

## 10. v6 (24 Dec 2026): the wide search, and the candidate that came out of it

Keshav's request: search everything for good novelties, then build the best one. Status: **a candidate.** An AI read the sources below, most of them in extracts. No outside review.

### 10.1 Recommended main claim: counted comparisons
**The gap.** A leak accusation comes with an error rate for *one* comparison. The accuser usually owns the document, runs the software, and can compare as many files as they like. Whoever compares enough of them finds one that
fits an innocent person and shows only that one. In the papers, patents and products read, nobody states an error that covers all tries **and** lets an outsider check how many there were.

**The property.** (1) *The error covers the search:* the chance that anybody is ever named without a copy of theirs having been used stays below a limit fixed before release, for any number of files, also if each file is made from all
answers before. (2) *The count can be checked:* from the match, the log and the witness's key, an outsider sees every earlier comparison for this document, failed ones too, or refuses.

**Why it can work at all.** Counting an owner's own tests is hopeless as long as the owner can test alone. In a fingerprinting scheme where the owner does not know the codewords, they cannot: somebody else has to compare. That somebody can count.

**What we have:** the mechanism in the product (`looks.py`), a machine-checked proof of the limit for any number of files (`proofs/`), an outside checker, and a simulation: [COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md).

| Closest | What it does | What it lacks, as far as it was read |
|---|---|---|
| **Kuribayashi and Funabiki 2019**, "Decentralized tracing protocol for fingerprinting system", doi 10.1017/atsip.2018.28. *The closest in cryptography* | A server scores for the seller and answers yes or no. On repeated requests: "the number of request is limited in the proposed method, and hence, it is difficult" | no error over all requests, no proof, no public count |
| **STAR 2019**, arXiv 1901.10875. *The closest in statistics* | A public list of every statistical test on a data set, with error control over all of them, which anybody can audit | assumes that the data owner does not work with the testers. In a leak case the owner *is* the tester |
| EvidenceTree, arXiv 2612.02770 (Dec 2026) | An auditable ledger of tests by AI agents, inconclusive ones too | not about leaks, codes or framing; trusts the host |
| **Karim et al. 2026, Opal**, arXiv 2612.20280 (12 Dec 2026, preprint; Sections 1 to 7 and Appendices B, E and G read, the cryptographic Appendices C, D and F not). *The closest in purpose* | Proves to a verifier that an AI model carries its owner's watermark. The owner may be dishonest. "The budget is charged when a challenge is issued, even if a proof is abandoned"; the errors of all attempts are added up | the owner holds the detector and can try every model whose parameters it has, published ones for instance, alone before the first session, and no session shows that (as in Proposition 1; this is our inference, the paper does not discuss it). For other models it gets the parameters only in the dispute (their assumption A1). The verifier keeps the count, not a public log. The error grows with the number of attempts. It also needs a calibration on unmarked models: 3 of 256 untrained test models passed at an error set to 2^-10 because 20 reference models did not cover them (Appendix B.2). "Fingerprinting is out of scope" |
| **Huang, Abbasi and Reiter 2026**, arXiv 2612.21343 (14 Dec 2026, preprint; Sections 1 to 8 read, Appendices B and C in parts) | Says what evidence of data use needs: the claimant "must not search over multiple executions [...] or selectively report favorable results" | a requirement, no mechanism: the verifier repeats the run that was reported. How it would notice one that was not, the text does not say (searched in full) |
| **Luan et al. 2026, VOW**, arXiv 2604.27666 (Apr 2026, revised 9 Oct 2026, preprint; abstract and extracts read) | An auditor cannot test a text without the key holder, who helps without seeing it; others can recompute the result. Warns that trying several setups and reporting one that passes is multiple testing | assumes that the auditor is honest; no count of tests and no error over all of them. The key holder sees only how many word pairs were asked about |
| **Chettupalli and Dingari 2026**, arXiv 2611.40028 (29 Nov 2026, preprint; Sections 1 to 5, 7.4, 7.5 and 8, Appendices B and G read in full, the rest in extracts). *The closest in structure* | A registry admits skills for AI agents: hidden test variants, every started attempt counts, one error over all attempts, a decision that anybody can recompute | another problem: no leak, no codes or coalitions, no accuser who owns the data. Every exam gets new tests, while one set of marks has to serve all our comparisons and the opponent knows some of them. Trusts the proctor to keep the tests secret and the registry to link repeated submissions |
| VanderPlas et al., PNAS 2024, doi 10.1073/pnas.2401326121 | Shows that hidden multiple comparisons raise error rates in forensics | the problem, not a mechanism |
| Dynamic Tardos, Laarhoven et al. 2013, doi 10.1109/tit.2013.2251756, and the line behind it | Error over many rounds of tracing | the tracer is trusted; tries that are kept back are not considered |
| Tian and Ramdas 2021, doi 10.1177/0962280220983381 | Getting stricter with each test so that all of them stay within one error rate | statistics; we use the principle and cite it |
| Liu et al., "False Claims against Model Ownership Resolution", arXiv 2304.06607; Cohen et al., arXiv 2405.11109 | Dishonest accusers of AI models; watermarks when many users adapt | no count that an outsider can check |
| US 12,657,264 B1 | Logs credentials with witness signatures and uses a threshold fixed beforehand | no count of detections |
| Products: Parchmark, TraceReceipt, EchoMark and others | A log of detections, or a chance of error for each result | the log is the vendor's own; no error over all scans |

**Known parts, cited and not claimed:** getting stricter with each test, committing the rule before release (Charpentier et al. 2011), witnessed logs, group decoding, a second party that scores.

**Strongest rejection argument:** "This is a union bound and a log." **Answer:** both are old. New would be the definition, in which the party that tests is the opponent and owns the data; the order (number first, result second)
that makes a hidden try show; and a proof against an accuser who learns from every answer. A log alone does not do it, because an owner who knows the codewords can try in private first.

**Honest limits**
- The witness must not work with the accuser. If it does, it compares without a number. Several witnesses who draw make that harder.
- The counting is machine-checked; that the protocol really is the game in the proof is argued by hand. **A cryptographer has to check that before submission.**
- The limit is for each document, not for an organisation with thousands of them.
- It works with the word mark, which rewriting removes, and with ML-KEM, so it does not give candidate A's property. Joining the two is open.
- Only simulated recipients.

**Kill criterion:** a paper, patent or product in which the party that accuses cannot hide how many copies it compared, and the stated error covers all of them.
**Nearly met since 12 Dec 2026 by Opal** (table above): it counts what a dishonest owner does *in front of the verifier*. What it does alone stays hidden, and that is the part we prove cannot be counted unless the owner loses the marks.

### 10.2 All candidates, compared
| Candidate | Verdict | Why |
|---|---|---|
| **Counted comparisons** | **recommended main claim** | nothing found that does it; built; the bound is proven |
| A: an accusation that stays sound after a later break of public-key methods | keep as second pillar or later paper | no definition found, but the main proof is open and the mark too weak |
| C: a removal request the site can check (§9.3) | supporting contribution | built; the construction is simple |
| B: renewal from an inventory | engineering section | RFC 5698 and ETSI TS 119 511 cover most of it (§9.6) |
| Proving with zero knowledge that a detection was run correctly | dropped | exists for AI watermarks (PVMark, USENIX Security 2026; seen in extracts) |
| Text marks that survive collusion, or language models | dropped | crowded, and theirs are stronger |
| Evidence that can be erased and still checked | dropped | known technique (salted hashes in a log) |
| Hiding from the log who received a document | dropped | known technique, little to prove |
| Marking, searching and removing in one product | not research | each half is sold (§9.1) |

**Recommended order in the paper:** counted comparisons, then A as the model it belongs to, then C. The present title names A and B. One that would fit: *"How Many Copies Did You Compare? Leak Accusations Whose Error Covers the Whole Search"*.
**Decided by Keshav on 24 Dec 2026:** this title, and counted comparisons as the only main claim (§11).

### 10.3 Searches behind 10.1 (24 Dec 2026)
Public pages of IEEE Xplore, ACM and USENIX, IACR ePrint, arXiv, PubMed and PNAS, OpenAlex and Crossref, Google Patents, and product sites. Topics: repeated tracing and false accusations; limits on tracing requests; auditable or publicly
logged tracing; audited statistical tests; multiple comparisons in forensics and in DNA database searches; false claims about model ownership; attacks that use a detector's answers; watermark tests valid at any time; accountable search
in forensic databases. Also the 12 papers that cite Kuribayashi and Funabiki (titles) and two surveys by Megías, Kuribayashi and Qureshi (extracts): they repeat the limit on requests and add no count or bound.
**Nightly refresh, 25 Dec 2026:** OpenAlex, all years, two queries, titles only: "traitor tracing repeated accusations false accusation probability multiple testing number of comparisons transparency log" (8 results, none on the subject); "online error rate control watermark detection fingerprinting leaked documents verifiable count of tests" (8 results). By title, none counts comparisons in a public log. Two to look at: "PP-Mark: Provable and Publicly Verifiable Watermarking for Generative AI" (Ko, Kim, arXiv 2610.41170, 2026) and "Project SURAKSHA" (Deb, Zenodo 21638988, 2026; leak-resilient, publicly verifiable examinations). Neither was opened that night. Abstract of PP-Mark read on 24 Dec 2026 (UTC): it proves in zero knowledge how a mark was put into an image, so that forged marks fail; the abstract mentions no count of detection attempts. This does not show novelty.
**Not reached:** full texts behind the IEEE and ACM paywalls. Before any claim of novelty, somebody with library access has to search there and read the first three rows of the table in full.

## 11. v7 (24 Dec 2026): the paper has one claim

Keshav's decision ("Rebuild the paper around counted comparisons and update the slides"). The paper is now `docs/paper/leaktrace.tex` with the title "How Many Copies Did You Compare? Leak Accusations Whose Error Covers the Whole Search".
Candidates A and B are kept for a later paper (`docs/paper/later/forward_nonframeability.tex`), candidate C stays part of the product. **Everything here is still a candidate; no cryptographer has reviewed it.**

### 11.1 What is claimed
1. Two definitions for an accuser who is the opponent: search soundness (one error limit for a whole adaptive search) and countability (a stated number cannot be too low).
2. **Counting needs a second party** (Proposition 1). An accuser who can test files alone tests many and starts the protocol only with the one that fitted. Everybody else then sees exactly what they see from somebody who compared one file.
   So no log, witness or time stamp can tell the two apart.
3. A mechanism that meets both if the witness is honest, with a machine-checked limit for up to 100 recipients and any number of files.
4. Its price against the simplest alternative, one very strict rule, and measurements of the running system.

### 11.2 Two questions a reviewer will ask
**"Why not simply a stricter rule?"** It works, up to a number that has to be guessed beforehand. Places needed to report two people who mix their copies (calculated, `scripts/personal_proof.py`):

| One rule, safe for this many hidden files | Places | Counted, leak found as file number | Places |
|---|---|---|---|
| 1,000 | 141 | 1 to 10 | 111 |
| 1,000,000 | 185 | 111 | 161 |
| 10^12 | 273 | 1,111 | 179 |
| 2^64 | 378 | 111,111 | 214 |

(Numbers of 26 December 2026, when everybody in a report had to pass a test of their own. Before: 83 to 135 for the counted rule, 99 to 220 for the fixed one.)

If the length of the search were known, the fixed rule would even be a little cheaper. Counting pays because nobody can know it, and because the judge learns the number. No fixed rule helps against a tester that answers with a score.

**"Is the necessity result new?"** The idea is not. STAR (arXiv 1901.10875, threat model read in full) says in words that an owner with access to the data "can thereby trivially avoid executing tests" through their system, and assumes an owner who
does not work with the testers. We state it for leak accusations, prove it, and say what replaces the assumption: the owner of a document can be kept from knowing the marks. The paper credits them.

### 11.3 Read since §10
- **Kuribayashi and Funabiki 2019, in full.** A trusted centre issues the codewords, the seller computes encrypted scores, a server answers yes or no. They see that many requests could help a dishonest seller and say that the number is limited; they do not
  say to how many, give no error over all requests, and no way for a judge to check. They assume that seller and server do not work together, as we do. **Still the closest work.**
- **Charpentier et al. 2011** (read in full on 21 Dec): the provider knows half of each codeword and searches with it alone; a judge tests the other half. By Proposition 1 that private search cannot be counted.
- **VanderPlas et al. 2024:** recommend that the number of comparisons be reported. **National Research Council 1996, recommendation 5.1:** multiply the match probability by the size of the database. Both trust the examiner's number.
- **PVMark** (arXiv 2510.26274, USENIX Security 2026; extracts): proves that a detector ran correctly, not how often.
- **Dwork et al. 2015, Steinke and Ullman 2016:** adaptive questions; whoever asks is trusted. Cited for the step that adaptivity costs nothing while the answer is "nobody".

Not reached, as before: full texts behind the IEEE and ACM paywalls.

**Nightly refresh, 26 Dec 2026:** OpenAlex, 2021 and later, three queries, titles only: "mixed tuple innocent user accused with colluder joint decoder fingerprinting malicious accuser" (0 results), "false accusation bound every accused user adaptive tracing dishonest distributor" (3), "group accusation innocent framed colluding user traitor tracing" (6). By title nothing closer; none was opened. This does not show novelty.

**Nightly refresh, 28 Dec 2026:** OpenAlex, 2021 and later, three queries, titles only: "false accusation probability repeated tracing queries malicious accuser watermark" (7 results), "leak attribution error bound over all comparisons publicly
verifiable log" (1,574; the first 10 looked at), "fingerprinting tracing dishonest distributor many tests family-wise error witness" (2); one Crossref search and one search of an arXiv index. **Found: arXiv 2611.40028** (table in 10.1). It hides its tests, counts
abandoned attempts, shares one error over all of them after Tian and Ramdas, and lets anybody recompute the decision. **So this structure is no longer special in itself**, and the paper now says so. It is not about accusations, so the kill criterion of 10.1 is not met.
What stays a candidate: the two definitions for an accuser who owns the document, Proposition 1, the mechanism on fingerprinting codes with leakers who mix, its machine-checked limit, and its price. Seen by title only: DAWN (doi 10.1145/3474085.3475591), Project SURAKSHA.
Not reached: Scopus, Web of Science, Google Scholar, paywalled full texts. This does not show novelty.

**The quantum result on structured lattices, 28 Dec 2026.** "Galactic quasi-polynomial quantum algorithms for integral and module lattices" (Anthropic, November 2026, 283 pages, preprint, not peer reviewed) was read in parts: abstract, limitations (p. 13), parameter sets
(pp. 49-50), ML-KEM and ML-DSA (pp. 77-78). The proofs were not read or checked. Its authors: "the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA". The bounds hold as the ring degree grows; the standards keep it at 256. Read in full: the assessment of the
Cryptography Incident Review Group (30 Nov 2026, https://cirg.org/statements/1/: "vastly more computation than the best previously known attacks"; use the highest security level, combine schemes on different foundations) and NIST's statement (3 Dec 2026).
- **For the paper:** encryption (A3) and signatures (A2) rest on the same kind of lattice here, so one advance could end both. The section on limits says this now, in the full version.
- **For the choice of algorithms:** nothing changes (Keshav's decision of 20 Dec 2026). A second key encapsulation on another foundation is an open idea for the queue, not built.
- **Whose word it is:** the AI that drafts this paper comes from the company that published the result. The paper therefore rests its judgement on the review group and on NIST, not on the authors alone.
- **Classical attacks (looked up on 29 Dec 2026):** Gao, Han and Hu, arXiv 2610.11254 (8 Oct 2026, preprint; abstract read) give algorithms with about 2^(n / (2 ln ln n)) steps for families that belong to ML-KEM and ML-DSA; "our results do not establish a reduction in the concrete
  security of the currently specified parameter sets". The full version cites them. This may not be the work that the review group means in its footnote 1, which speaks of attacks that use a refutation of the Exponential Time Hypothesis: one search found no such paper.

**Refresh, 29 Dec 2026: the claim is narrower again.** Two queries in an index of arXiv papers (from June 2025: "accuser hides failed searches: verifiable count of comparisons before a watermark or fingerprint accusation ...", 15 results; "resubmission-proof or
retry-proof certification with alpha spending and publicly verifiable log of all attempts", 12), titles and abstracts; two in Crossref (10 and 6 results, titles), nothing on the subject. Opened: arXiv 2612.20280, 2612.21343, 2611.40028 and, to rule it out, 2611.07888
(CountScan counts matching words inside one text, not comparisons).
- **No longer ours:** that somebody else counts the attempts of a dishonest owner, abandoned ones too, and adds up their errors. Opal does that for proofs of ownership; the authors are those of ZK-Trace.
- **Still a candidate:** (1) the proof that this is not enough while the owner can test alone, and that nobody else can see the difference; (2) a tracing scheme in which the owner cannot, for fingerprinting codes with leakers who mix; (3) a limit that does not grow with the
number of files, because the rule gets stricter with it; (4) the number is public and part of the evidence. Opal's error is a constant times the number of attempts.
- **Useful for the introduction:** Huang, Abbasi and Reiter ask for exactly what we build, for another kind of evidence.
- **The schedule:** a rule that only gets stricter needs, in the long run, more than log2 of the number of files in extra places (3.3 for each tenfold number); ours takes 4. Chettupalli and Dingari, Corollary 8, state the general fact and call it classical (Elias 1975).
Not reached: Scopus, Web of Science, Google Scholar, IEEE Xplore, paywalled full texts. This does not show novelty.

**Refresh, 30 Dec 2026: Opal and Huang et al. read further; the candidate claim stays as it was on 29 Dec.** Three queries in an index of arXiv papers and PubMed (12 results each, titles and abstracts: "publicly verifiable count of watermark detection attempts so that a dishonest
accuser cannot hide repeated tests", from June 2026; "false accusation bound for leaked document attribution with transparency log and independent witness, traitor tracing by an untrusted distributor", from June 2025; "multiple comparisons problem forensic database search
dishonest examiner undisclosed searches cryptographic commitment or log", from 2024). Three in OpenAlex, 2021 and later, titles (77, 13 and 7 results, the first 10 looked at) and one in Crossref (10): nothing on the subject. Opened: VOW (table in 10.1). The kill criterion of 10.1 is not met by anything read.
- **Opal, an example for Proposition 1.** The error of its test holds for models that the calibration covers. An owner who can test alone can look for a model that it does not cover, and fresh probes in the dispute do not undo that choice (our inference; the paper does not discuss it).
  Our limit does not depend on such a calibration, because the witness draws the codewords at random.
- **Huang et al., support for the kind of test.** A claimant who follows the protocol still got false claims past tests that compare scores or look for a chosen signal (on average 37 to 100 % and 32 to 88 % of the attempts, by method). Tests against secret random marks kept their error, "conditional on the
  claimant" drawing the marks and reporting as prescribed (7.2). In our scheme the witness does both. That our test is of this kind is our reading, not theirs.
- **Not read:** Opal's cryptographic Appendices C, D and F. They are for the cryptographer who checks Proposition 1.
Not reached: Scopus, Web of Science, Google Scholar, IEEE Xplore, paywalled full texts. This does not show novelty.

**Refresh, 31 Dec 2026: nothing meets the kill criterion; the candidate claim stays as it was on 29 Dec.** Three queries in an index of arXiv papers and PubMed (15 results each, titles and abstracts): "number of tests or comparisons made by an accuser recorded by a third party so
that a leak attribution or fingerprint match cannot be cherry-picked" (from 2021), "watermark detection with family-wise error control over repeated adaptive queries, malicious detector operator, public verifiability" (from June 2025), "verifiable statistics p-hacking prevention
commitment log of hypothesis tests on private data, untrusted analyst" (from 2025). Three in OpenAlex (10, 43 and 580 results, the first 12 titles of each) and one in Crossref (the first 12 titles).
- **Read in extracts and now cited:** Dao et al., "Are AI Watermarks Valid?" (arXiv 2611.41706, 30 Nov 2026, preprint). An error that holds on average over a watermark's keys need not hold for the key in use; they ask that nearly every key be good. Our definition of search soundness is
  of this kind, for a whole adaptive search. They consider neither hidden tests nor a dishonest tester in what was read. It supports the definition and takes nothing from the claim. Wang et al. (arXiv 2612.46062, 29 Dec 2026; abstract) work on the same problem.
- **Near, by the abstract, not the same:** Karamuk et al., "NoCherry" (arXiv 2611.21222, 16 Nov 2026): a data holder commits to all items, a public beacon picks the sample, and a name agreed with the servers "stops repeated or abandoned draws". Sampling, not accusing. It is the same thought, that
  tries have to be registered before their result exists.
- **Title only, no abstract found:** Hosur, "Colophon: Per-user Traitor Tracing for Chatbot Text that Survives Paraphrase" (SSRN, doi 10.2139/ssrn.7287199, 2026). To be opened by somebody with access.
Not reached: Scopus, Web of Science, Google Scholar, IEEE Xplore, SSRN, paywalled full texts. This does not show novelty.

**Refresh, 1 Jan 2027: nothing meets the kill criterion; the candidate claim stays as it was on 29 Dec.** Three queries in an index of arXiv papers and PubMed (10, 10 and 8 results, titles and abstracts, from 15 Nov 2026): "bounding false accusations over all comparisons made by a dishonest accuser, where each
comparison is recorded in a log before its result", "verifiable number of detection attempts, selective reporting, watermark or fingerprint evidence against a data recipient, witness or notary", "append-only ledger of hypothesis tests against a dishonest analyst who runs tests in private, one error rate over
all tests, publicly checkable". Three in OpenAlex (from Oct 2026: 11, 15 and 183 results, the first 12 titles of each) and one in Crossref (the first 10 titles).
- **New, near, read in extracts and now cited: ZK-Bind** (Li et al., arXiv 2612.28856, 17 Dec 2026, preprint). A provider who may choose among many nonces after the fact can make almost any human text pass; the scheme takes that choice away inside a zero-knowledge proof. It is again the thought that private tries
  spoil the error. The game fixes one text, drawn independently after the key was committed. Who goes through many texts, or many found files, is not counted in what was read. It takes nothing from the claim, but it is one more work in which the claimant itself is dishonest.
- **Near, abstract only, not cited:** Liu et al., "Controlling False Discoveries via Auditing Scientific Agents" (arXiv 2612.23740, 15 Dec 2026): claims are registered, then tested on data that the agent never saw. The agent is unreliable, not an opponent, and nobody is accused.
- **Works known by their record only:** Frattolillo 2021 read, three others taken out of the paper (docs/paper/LITERATURE_2021_2026.md). "Log first, answer second" now rests on Ryan 2017 and Cheval et al. 2023 (IEEE EuroS&P), whose trustees decrypt if and only if the log's proof is right.
Not reached: Scopus, Web of Science, Google Scholar, IEEE Xplore, SSRN, IACR ePrint (refuses automatic access), paywalled full texts. This does not show novelty.

**Citation round, 1 Jan 2027 (with the survey for docs/METHODOLOGY.md): nothing meets the kill criterion.** References and citing works of four close papers in OpenAlex, titles only: Kuribayashi and Funabiki 2019 (25 references, 12 citing works), ZK-Trace (39 and 1),
Charpentier et al. 2011 (10 and 25 of 43), STAR (10 and 4). No title names a count of comparisons that an outsider can check.
- **To be read in full before the paper is sent: PeQES** (Meißner et al., ACM SAC 2021, doi 10.1145/3412841.3441997, abstract read; it cites STAR): a platform that enforces a registered analysis with trusted computing, so that a study is not analysed in another way. No accusation, no dishonest owner of the data in the abstract.
- **Same thought in another field:** Thibault et al. 2023 (doi 10.1098/rsos.230568, abstract and one passage read) mention a data service that "publicly logs all analyses run" against selective reporting. An idea in a survey paper, no mechanism in what was read.
Not reached: Scopus, Web of Science, Google Scholar, paywalled full texts. This does not show novelty.

**Refresh, 2 Jan 2027: nothing meets the kill criterion.**
- **PeQES, now read in full** (authors' version, arXiv 2103.05544): the closest work on "one analysis only". Researchers are modelled as "fully malicious", the ethics board as honest, Intel SGX as unbroken. The platform "executes the pre-defined and signed analysis script exactly once", and only the
  hardware can read the answers. So it *prevents* a second try for one registered study. It gives no number, no error over several studies, and it accuses nobody. Decisive difference: an owner who searches for a leak already holds the documents and can compare alone, so nothing can be locked away from it. **Cited** beside STAR in the full version.
- **Thibault et al. 2023, read in extracts** (the publisher's and PubMed Central's pages refuse automatic access): data services "could" provide "a secure data environment that publicly logs all analyses run", and OpenSAFELY in England already publishes every submitted analysis script. A public count of analyses therefore exists in
  medicine as a practice, where the operator holds the data and is trusted. Not cited: no mechanism for a dishonest holder of the data, and no error rule in what was read.
- **Query** in an index of arXiv and medical papers, from 10 Dec 2026 on, 10 results, titles and abstracts: "accusation against a data recipient by an untrusted owner: number of comparisons or detection attempts attested by a third party, error bound over the whole search". Known: ZK-Bind, Huang et al. New and near, **abstract only**, not cited:
  Gang, "Optimal testing with evidence selected by opposing experts" (arXiv 2612.36037, 22 Dec 2026): two experts pick their evidence from pools of unknown size, and the error stays under control because each uses the other's search. Wang, "The Cost of Selective Reporting under Limited Verification" (arXiv 2612.21522, 14 Dec 2026). Neither abstract has a count that an outsider can check. Gang should be read before the paper is sent.
Not reached: Scopus, Web of Science, Google Scholar, IEEE Xplore, paywalled full texts. This does not show novelty.

### 11.4 After the critic's feedback (25 Dec 2026)
**Since 26 Dec 2026 the program uses the rule described here**, and `proofs/Found.v` shows who is still found: two people who mix always from 111 places on, three from 379. Not reviewed by a cryptographer.
**Read further.** Kuribayashi and Funabiki 2019 in full, STAR 2019 Sections 4 to 6 in extracts: neither meets the kill criterion of section 10.1. **New and close:** ZK-Trace (Karim et al., IEEE TAES 2026, doi 10.1109/TAES.2026.3738067), extracts:
budget of 0.001 for each investigation, honest tracer, and the sentence "Repeated investigations need a separately allocated total budget". It states the open problem that counted comparisons answer.

**The limit had a gap** (an innocent person beside a helper, docs/paper/FEEDBACK_2026-12-25.md). The rule that closes it is **not claimed as an idea**: Meerwald and Furon (arXiv 1104.5616) test a member given the others, and Laarhoven
(arXiv 1404.2825) names mixed tuples as an open problem. Candidate, within the sources read: an accuser who causes it on purpose, and an exact, machine-checked bound for everybody named over any number of files.

**Searched on 25 Dec 2026:** OpenAlex (8 queries, 2021 and later, titles), the 12 papers that cite Kuribayashi and Funabiki (titles), an index of arXiv papers (2 queries, abstracts), one web search on joint decoding. **Not reached:** Scopus and Web of
Science (blocked, licence needed; queries ready in docs/paper/SEARCH_SCOPUS_WOS.md), and paywalled full texts. This does not show novelty.
