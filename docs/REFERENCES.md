# LeakTrace + ECDAT — references, base papers and research gap

## How these references were checked
Every paper below was looked up on 2 Dec 2026 in OpenAlex (by DOI or title) or arXiv, and its title, first author and year matched; DOIs were corrected where the lookup showed a different one. Standards and web pages are listed separately and were not checked that way. This list comes from targeted searches, **not a systematic literature review**: the gap statement is a working position to be confirmed, not a novelty claim. Never cite a paper in the manuscript without reading it.

## Base paper(s)
- **[crosby2009]** Scott A. Crosby and Dan S. Wallach. "Efficient Data Structures for Tamper-Evident Logging". *USENIX Security Symposium*, 2009.
  - *Why it is the base:* Tamper-evident logging with efficient proofs; LeakTrace's append-only log of release receipts builds on this line, with inclusion and consistency proofs.
- **[tardos2008]** Gabor Tardos. "Optimal probabilistic fingerprint codes". *Journal of the ACM*, 2008. https://doi.org/10.1145/1346330.1346335
  - *Why it is the base:* Optimal probabilistic fingerprinting codes; basis of LeakTrace's receipt-bound watermark, including a decoder that may answer "inconclusive".
- **[hess2026cbom]** Basil Hess. "The Anatomy of Cryptography Bills of Materials: Standardization and Practice in CycloneDX". *Communications in Computer and Information Science*, 2026. https://doi.org/10.1007/978-3-032-28946-9_1
  - *Why it is the base:* Cryptography bills of materials in CycloneDX; ECDAT emits a signed CBOM and evaluates discovery against seeded ground truth.

## The gap we are trying to fill
**LeakTrace.** *Updated 3 Dec 2026 after a prior-art check – see [NOVELTY.md](NOVELTY.md).* Proof-gated key release (accountable decryption: Ryan 2017; Li et al., TIFS 2024), watermark commitments on a ledger (Frattolillo 2020–2025; Chen et al. 2026), non-frameable Tardos fingerprinting (Charpentier et al. 2011; Kiayias et al. 2015) and post-quantum signed logs (Bailey 2026; Fugkeaw et al. 2026) all already exist, so combining them is not a novelty. The candidate gap is **forward non-frameability**: in the work found, the soundness of a traitor accusation rests on public-key assumptions (homomorphic encryption, oblivious transfer, ZK, ECDSA), and no scheme defines or keeps accusation soundness after those primitives are broken. Note: the Wathīqa IETF draft already preserves *data* evidence across algorithm breaks, so the claim is limited to the recipient-specific attribution chain (assignment, receipt, accusation). LeakTrace aims to do that with hash-only codeword binding in a witnessed Merkle log, a Tardos bias vector and threshold committed before release (a verifiable, non-tunable accusation), and SLH-DSA evidence renewal. Working position until a systematic review confirms it.

**ECDAT.** Crypto-misuse detectors (Zhang et al. 2022; CamBench 2022; Xia et al. 2025) find bugs in how APIs are used; CBOM work standardises the inventory format. The gap ECDAT targets is **measured discovery quality**: scanning source, binaries *and* containers against **seeded ground truth**, reporting **precision/recall**, and emitting a **signed CycloneDX CBOM** — then running it on LeakTrace itself.

## Related work by theme

### Merkle trees, transparency logs and witnessing
- **[merkle1987]** Ralph C. Merkle. "A Digital Signature Based on a Conventional Encryption Function". *Advances in Cryptology -- CRYPTO '87*, 1987. https://doi.org/10.1007/3-540-48184-2_32
- **[crosby2009]** Scott A. Crosby and Dan S. Wallach. "Efficient Data Structures for Tamper-Evident Logging". *USENIX Security Symposium*, 2009.
- **[melara2015coniks]** Marcela S. Melara et al. "CONIKS: Bringing Key Transparency to End Users". *USENIX Security Symposium*, 2015.
- **[syta2016]** Ewa Syta et al. "Keeping Authorities "Honest or Bust" with Decentralized Witness Cosigning". *IEEE Symposium on Security and Privacy*, 2016. https://doi.org/10.1109/SP.2016.38

### Fingerprinting and traitor tracing (watermarking)
- **[chor1994]** Benny Chor et al. "Tracing Traitors". *Advances in Cryptology -- CRYPTO '94*, 1994. https://doi.org/10.1007/3-540-48658-5_25
- **[boneh1998]** Dan Boneh and James Shaw. "Collusion-secure fingerprinting for digital data". *IEEE Transactions on Information Theory*, 1998. https://doi.org/10.1109/18.705568
- **[tardos2008]** Gabor Tardos. "Optimal probabilistic fingerprint codes". *Journal of the ACM*, 2008. https://doi.org/10.1145/1346330.1346335

### Repeated comparisons and hidden tries (added 24 Dec 2026, for the paper and docs/COUNTED_COMPARISONS.md; read in extracts unless marked)
- **[kuribayashi2019]** Minoru Kuribayashi and Nobuo Funabiki. "Decentralized Tracing Protocol for Fingerprinting System". *APSIPA Transactions on Signal and Information Processing*, 2019. https://doi.org/10.1017/atsip.2018.28 (original source, kept; **read in full**)
- **[meissner2021peqes]** Echo Meißner et al. "PeQES: A Platform for Privacy-enhanced Quantitative Empirical Studies". *ACM/SIGAPP SAC*, 2021. https://doi.org/10.1145/3412841.3441997 (read in full, authors' version)
- **[servan2019star]** Sacha Servan-Schreiber et al. "STAR: Statistical Tests with Auditable Results". *arXiv*, 2019. https://arxiv.org/abs/1901.10875 (original source, kept; design and threat model read)
- **[chettupalli2026skills]** Sai Praveen Chettupalli and Narahara Chari Dingari. "Certifying That an Agent Skill Helps: Anytime-Valid, Resubmission-Proof and Verifiable Admission for Skill Registries". *arXiv*, 2026. https://arxiv.org/abs/2611.40028 (added 28 Dec 2026)
- **[karim2026opal]** Redwanul Karim et al. "Hide It All, Prove It Anyway: Opal, a Function-Hiding, Anytime-Valid Zero-Knowledge Proof of Model Ownership". *arXiv*, 2026. https://arxiv.org/abs/2612.20280 (added 29 Dec 2026; Sections 1 to 7 and Appendices B, E and G read, the cryptographic Appendices C, D and F not; the closest in purpose)
- **[huang2026misalignment]** Zonghao Huang, Shaheer Abbasi and Michael K. Reiter. "Hypothesis Misalignment in ML Data-Use Auditing: When Statistical Guarantees Fail to Control False Accusations". *arXiv*, 2026. https://arxiv.org/abs/2612.21343 (added 29 Dec 2026; Sections 1 to 8 read, the details of the attacks in Appendices B and C in parts)
- **[luan2026vow]** Xiaokun Luan et al. "VOW: Verifiable and Oblivious Watermark Detection for Large Language Models". *arXiv*, 2026. https://arxiv.org/abs/2604.27666 (added 30 Dec 2026; abstract and extracts read)
- **[bacon2026evidencetree]** Pierre-Luc Bacon et al. "EvidenceTree: An Auditable Confirmation Harness for Adaptive Scientific Agents". *arXiv*, 2026. https://arxiv.org/abs/2612.02770
- **[vanderplas2024]** Susan VanderPlas et al. "Hidden Multiple Comparisons Increase Forensic Error Rates". *PNAS*, 2024. https://doi.org/10.1073/pnas.2401326121
- **[tian2021fwer]** Jinjin Tian and Aaditya Ramdas. "Online Control of the Familywise Error Rate". *Statistical Methods in Medical Research*, 2021. https://doi.org/10.1177/0962280220983381
- **[liu2023falseclaims]** Jian Liu et al. "False Claims against Model Ownership Resolution". *arXiv*, 2023. https://arxiv.org/abs/2304.06607
- **[dao2026valid]** Nghi Dao et al. "Are AI Watermarks Valid?". *arXiv*, 2026. https://arxiv.org/abs/2611.41706 (added 31 Dec 2026; abstract and extracts read: definition of PAC-validity, recommendations)
- **[li2026zkbind]** Xiaoyu Li et al. "ZK-Bind: Stealing-Resistant Zero-Knowledge Watermarking for Large Language Models". *arXiv*, 2026. https://arxiv.org/abs/2612.28856 (added 1 Jan 2027; extracts read: threat model, grinding game, theorem on grinding, attack results)
- **[cohen2024adaptive]** Aloni Cohen et al. "Watermarking Language Models for Many Adaptive Users". *arXiv*, 2024. https://arxiv.org/abs/2405.11109
- **[laarhoven2013]** Thijs Laarhoven et al. "Dynamic Tardos Traitor Tracing Schemes". *IEEE Transactions on Information Theory*, 2013. https://doi.org/10.1109/TIT.2013.2251756 (original source, kept)
- **[meerwald2012]** Peter Meerwald and Teddy Furon. "Toward Practical Joint Decoding of Binary Tardos Fingerprinting Codes". *IEEE TIFS*, 2012. https://doi.org/10.1109/TIFS.2012.2195655 (original source, kept)
- **[nrc1996]** National Research Council. *The Evaluation of Forensic DNA Evidence*. The National Academies Press, 1996. https://doi.org/10.17226/5141 (original source, kept; recommendation 5.1 read)
- **[memon2001buyer]** Nasir Memon and Ping Wah Wong. "A Buyer-Seller Watermarking Protocol". *IEEE Transactions on Image Processing*, 2001. https://doi.org/10.1109/83.913598 (original source, kept)
- **[cox1998tampering]** Ingemar J. Cox and Jean-Paul M. G. Linnartz. "Some General Methods for Tampering with Watermarks". *IEEE JSAC*, 1998. https://doi.org/10.1109/49.668980 (original source, kept)
- **[dwork2015holdout]** Cynthia Dwork et al. "Generalization in Adaptive Data Analysis and Holdout Reuse". *arXiv*, 2015. https://arxiv.org/abs/1506.02629 (original source, kept)
- **[steinke2016interactive]** Thomas Steinke and Jonathan Ullman. "Interactive Fingerprinting Codes and the Hardness of Preventing False Discovery". *ITA*, 2016. https://doi.org/10.1109/ITA.2016.7888199 (original source, kept)
- **[ramdas2023anytime]** Aaditya Ramdas et al. "Game-Theoretic Statistics and Safe Anytime-Valid Inference". *Statistical Science*, 2023. https://doi.org/10.1214/23-STS894
- **[duan2026pvmark]** Haohua Duan et al. "PVMark: Enabling Public Verifiability for LLM Watermarking Schemes". *USENIX Security Symposium*, 2026. https://arxiv.org/abs/2510.26274
- **[hicks2023sok]** Alexander Hicks. "SoK: Log Based Transparency Enhancing Technologies". *arXiv*, 2023. https://arxiv.org/abs/2305.01378
- **[abdelnabi2021awt]** Sahar Abdelnabi and Mario Fritz. "Adversarial Watermarking Transformer". *IEEE S&P*, 2021. https://doi.org/10.1109/SP40001.2021.00083
- **[yoo2023multibit]** KiYoon Yoo et al. "Robust Multi-bit Natural Language Watermarking through Invariant Features". *ACL*, 2023. https://doi.org/10.18653/v1/2023.acl-long.117
- **[smith2007tesseract]** Ray Smith. "An Overview of the Tesseract OCR Engine". *ICDAR*, 2007. https://doi.org/10.1109/ICDAR.2007.4376991 (original source, kept)
- **[brown1979]** W. Nelson Francis and Henry Kučera. *Manual of Information to Accompany a Standard Corpus of Present-Day Edited American English*. Brown University, 1964, revised 1979 (original source, kept)
- **[coq2023]** The Coq Development Team. *The Coq Proof Assistant, version 8.18.0*, 2023. https://doi.org/10.5281/zenodo.1003420

### Quantum attacks on hash functions (added 24 Dec 2026; original sources, kept)
- **[brassard1998]** Gilles Brassard et al. "Quantum Cryptanalysis of Hash and Claw-Free Functions". *LATIN '98*, 1998. https://doi.org/10.1007/BFb0054319
- **[grover1996]** Lov K. Grover. "A Fast Quantum Mechanical Algorithm for Database Search". *ACM STOC*, 1996. https://doi.org/10.1145/237814.237866
- **[chailloux2017]** André Chailloux et al. "An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography". *ASIACRYPT*, 2017. https://doi.org/10.1007/978-3-319-70697-9_8 (abstract read)

### Post-quantum primitives (pqcore)
- **[bos2018kyber]** Joppe Bos et al. "CRYSTALS -- Kyber: A CCA-Secure Module-Lattice-Based KEM". *IEEE European Symposium on Security and Privacy*, 2018. https://doi.org/10.1109/EuroSP.2018.00032
- **[ducas2018dilithium]** Leo Ducas et al. "CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme". *IACR Transactions on Cryptographic Hardware and Embedded Systems*, 2018. https://doi.org/10.46586/tches.v2018.i1.238-268
- **[bernstein2019sphincs]** Daniel J. Bernstein et al. "The SPHINCS+ Signature Framework". *ACM CCS*, 2019. https://doi.org/10.1145/3319535.3363229
- **[krawczyk2010hkdf]** Hugo Krawczyk. "Cryptographic Extraction and Key Derivation: The HKDF Scheme". *Advances in Cryptology -- CRYPTO 2010*, 2010. https://doi.org/10.1007/978-3-642-14623-7_34

### Post-quantum migration and crypto-agility
- **[mosca2018]** Michele Mosca. "Cybersecurity in an Era with Quantum Computers: Will We Be Ready?". *IEEE Security & Privacy*, 2018. https://doi.org/10.1109/MSP.2018.3761723
- **[ott2019]** David Ott and Christopher Peikert. "Identifying Research Challenges in Post Quantum Cryptography Migration and Cryptographic Agility". *arXiv*, 2019. https://arxiv.org/abs/1909.07353
- **[zhang2026pqcse]** Lei Zhang. "Toward Quantum-Safe Software Engineering: A Vision for Post-Quantum Cryptography Migration". *ICSE Companion*, 2026. https://doi.org/10.1145/3774748.3795653

### Cryptographic discovery, misuse detection and CBOM (ECDAT)
- **[egele2013]** Manuel Egele et al. "An empirical study of cryptographic misuse in Android applications". *ACM CCS*, 2013. https://doi.org/10.1145/2508859.2516693
- **[kruger2017cognicrypt]** Stefan Kruger et al. "CogniCrypt: Supporting developers in using cryptography". *IEEE/ACM ASE*, 2017. https://doi.org/10.1109/ASE.2017.8115707
- **[rahaman2019cryptoguard]** Sazzadur Rahaman et al. "CryptoGuard: High Precision Detection of Cryptographic Vulnerabilities in Massive-sized Java Projects". *ACM CCS*, 2019. https://doi.org/10.1145/3319535.3345659
- **[hess2026cbom]** Basil Hess. "The Anatomy of Cryptography Bills of Materials: Standardization and Practice in CycloneDX". *Communications in Computer and Information Science*, 2026. https://doi.org/10.1007/978-3-032-28946-9_1

### Found on IEEE Xplore (2 Dec 2026)
- **[hasan2024pqcmig]** Khondokar Fida Hasan et al. "A Framework for Migrating to Post-Quantum Cryptography: Security Dependency Analysis and Case Studies". *IEEE Access*, 2024. https://doi.org/10.1109/ACCESS.2024.3360412
- **[nather2024]** Christian Nather et al. "Migrating Software Systems Toward Post-Quantum Cryptography -- A Systematic Literature Review". *IEEE Access*, 2024. https://doi.org/10.1109/ACCESS.2024.3450306

### Found on Google Scholar and ACM DL (2 Dec 2026)
- **[fugkeaw2026]** Somchart Fugkeaw et al. "Optimized Post-Quantum Attribute-Based Logging for Real-Time and Tamper-Evident Cloud Forensics". *IEEE Transactions on Cloud Computing*, 2026. https://doi.org/10.1109/TCC.2026.3681599
- **[bailey2026]** Sean Robert Bailey. "ArchivioMD: Tamper-Evident Publishing with Post-Quantum Signatures on Commodity Hosting Infrastructure". *Preprints.org (not peer reviewed)*, 2026. https://doi.org/10.20944/preprints202604.1015.v1
- **[garciacid2024]** Marta Irene Garcia Cid and others. "PQ-REACT: Post Quantum Cryptography Framework for Energy Aware Contexts". *ARES (ACM)*, 2024. https://doi.org/10.1145/3664476.3670868

### Accountable decryption, watermarking protocols, asymmetric fingerprinting, long-term evidence (added 3 Dec 2026; title/author/year from OpenAlex)
- **[ryan2017accdec]** Mark D. Ryan. "Making Decryption Accountable". *Security Protocols XXV (SPW)*, pp. 93–98, 2017. https://doi.org/10.1007/978-3-319-71075-4_11
- **[li2024accdec]** Rujia Li et al. "Accountable Decryption Made Formal and Practical". *IEEE Transactions on Information Forensics and Security*, vol. 20, pp. 620–635, 2025. https://doi.org/10.1109/TIFS.2024.3515808 (only the authors' slides read, 1 Jan 2027; no longer cited in leaktrace.tex)
- **[cheval2023transparency]** Vincent Cheval, José Moreira and Mark Ryan. "Automatic Verification of Transparency Protocols". *IEEE European Symposium on Security and Privacy (EuroS&P)*, pp. 107–121, 2023. https://doi.org/10.1109/EuroSP57164.2023.00016 (added 1 Jan 2027; abstract, Section II, the model of transparent decryption and the conclusion read in the extended version, arXiv 2303.04500)
- **[pfitzmann1996asym]** Birgit Pfitzmann and Matthias Schunter. "Asymmetric Fingerprinting". *EUROCRYPT '96*, 1996. https://doi.org/10.1007/3-540-68339-9_8
- **[pfitzmann1997asym]** Birgit Pfitzmann and Michael Waidner. "Asymmetric fingerprinting for larger collusions". *ACM CCS*, 1997. https://doi.org/10.1145/266420.266453
- **[charpentier2011]** Ana Charpentier et al. "An Asymmetric Fingerprinting Scheme Based on Tardos Codes". *Information Hiding*, 2011. https://doi.org/10.1007/978-3-642-24178-9_4
- **[kiayias2015]** Aggelos Kiayias et al. "Communication Optimal Tardos-Based Asymmetric Fingerprinting". *CT-RSA*, 2015. https://doi.org/10.1007/978-3-319-16715-2_25
- **[bianchi2014]** Tiziano Bianchi and Alessandro Piva. "TTP-Free Asymmetric Fingerprinting Based on Client Side Embedding". *IEEE Transactions on Information Forensics and Security*, 2014. https://doi.org/10.1109/TIFS.2014.2340581
- **[bianchi2015]** Tiziano Bianchi, Alessandro Piva and Dasara Shullani. "Anticollusion solutions for asymmetric fingerprinting protocols based on client side embedding". *EURASIP Journal on Information Security*, 2015, art. 6. https://doi.org/10.1186/s13635-015-0023-y (publisher record checked by Keshav, 3 Dec 2026; OpenAlex match)
- **[frattolillo2020]** Franco Frattolillo. "A Watermarking Protocol Based on Blockchain". *Applied Sciences*, 2020. https://doi.org/10.3390/app10217746
- **[frattolillo2021]** Franco Frattolillo. "Blockchain and Cloud to Overcome the Problems of Buyer and Seller Watermarking Protocols". *Applied Sciences*, vol. 11, no. 24, art. 12028, 2021. https://doi.org/10.3390/app112412028 (open access; Sections 4.2 to 4.4, 5 in parts and the conclusion read, 1 Jan 2027)
- **[chen2026wmcommit]** Zhanzhuo Chen et al. "Blockchain-Based Copyright Accountability with Encrypted Watermark Commitments". *MLMC*, pp. 1–6, 2026. https://doi.org/10.1109/MLMC69743.2026.11686827 (record only; no longer cited in leaktrace.tex since 1 Jan 2027)
- **[meng2021lts]** Long Meng and Liqun Chen. "Analysis of Client-Side Security for Long-Term Time-Stamping Services". *ACNS*, 2021. https://doi.org/10.1007/978-3-030-78372-3_2
- **[meng2022lts]** Long Meng and Liqun Chen. "A Blockchain-Based Long-Term Time-Stamping Scheme". *ESORICS*, 2022. https://doi.org/10.1007/978-3-031-17140-6_1
- **[backes2015lineage]** Michael Backes, Niklas Grimm and Aniket Kate. "Data Lineage in Malicious Environments". *IEEE TDSC*, 2015. https://doi.org/10.1109/TDSC.2015.2399296

### Added from the external novelty assessment (3 Dec 2026; checked in OpenAlex or on IETF Datatracker)
- **[chor2000]** Benny Chor, Amos Fiat, Moni Naor and Benny Pinkas. "Tracing traitors". *IEEE Transactions on Information Theory*, 2000. https://doi.org/10.1109/18.841169
- **[grover2026pqcbom]** Varun Grover, Prachi Gupta, Debasish Deb and Padmalav Sahoo. "An AI-Assisted Framework for Post-Quantum Cryptography Bill of Materials Discovery". *IEEE PKIA*, 2026. https://doi.org/10.1109/PKIA71423.2026.11732324 – closest ECDAT competitor (conference paper)
- **[wathiqa]** Mohamed Alhemeiri. "Post-Quantum Evidence Records with Algorithm Agility (Wathīqa Profile)". IETF Internet-Draft draft-alhemeiri-wathiqa-pqc-ers (experimental, not peer reviewed; -02 current). https://datatracker.ietf.org/doc/draft-alhemeiri-wathiqa-pqc-ers/ – closest competitor for evidence renewal
- **[cbomkit]** IBM CBOMkit (tool, baseline for ECDAT). https://github.com/IBM/cbomkit
- **[rfc4998]** RFC 4998, Evidence Record Syntax (ERS). https://www.rfc-editor.org/rfc/rfc4998
- **[rfc5698]** Thomas Kunz, Susanne Okunick and Ulrich Pordesch. RFC 5698, Data Structure for the Security Suitability of Cryptographic Algorithms (DSSC), 2009. https://www.rfc-editor.org/rfc/rfc5698 – original source; Appendix A.1 is our deadline check (added 24 Dec 2026)
- **[etsi119511]** ETSI TS 119 511 V1.2.1 (2025-10), policy and security requirements for providers of long-term preservation. https://www.etsi.org/deliver/etsi_ts/119500_119599/119511/01.02.01_60/ts_119511v010201p.pdf – read in extracts (added 24 Dec 2026)
- **[chen2026comsmark]** Mingyue Chen, Xin Liao, Yufeng Wu, Han Fang and Xiaoshuai Wu. "Screen-Conditioned Watermarking Against Multi-Screen Collusion Attacks". arXiv 2607.23553, 2026, not peer reviewed. https://arxiv.org/abs/2607.23553 – read in extracts; collusion of photographed screens, pictures only (added 24 Dec 2026)
- **[fips205]** NIST FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA). https://csrc.nist.gov/pubs/fips/205/final

## Standards, datasets and web sources (not checked against OpenAlex)
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM), Aug 2024 — standard
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (ML-DSA), Aug 2024 — standard
- NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard* (SLH-DSA), Aug 2024 — standard
- IETF RFC 6962, *Certificate Transparency* (Laurie, Langley, Kasper), 2013; RFC 9162, *Certificate Transparency Version 2.0*, 2021 — standards
- IETF RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)* (Krawczyk, Eronen), 2010 — standard
- NIST SP 800-38D, *Galois/Counter Mode (GCM) and GMAC*, 2007 — standard
- CycloneDX specification, Cryptography Bill of Materials (CBOM) — https://cyclonedx.org (specification)

## IEEE Xplore search (2 Dec 2026)
IEEE Xplore was searched through a web search restricted to ieeexplore.ieee.org (the site and its API are not reachable directly from the build environment); every hit kept above was then confirmed in OpenAlex by its DOI.
- Query: "post-quantum cryptography migration cryptographic inventory discovery agility"
- Finding: Both IEEE Access papers treat a cryptographic inventory as the first migration step but do not evaluate how accurately an inventory tool finds cryptography; that measured-discovery question is ECDAT's.

## Google Scholar and ACM Digital Library search (2 Dec 2026)
Google Scholar result pages were read through a web scraper; ACM DL was searched with a web search restricted to dl.acm.org. Every paper kept was confirmed in OpenAlex (title, first author, year) and its DOI recorded.
- Query: [Google Scholar, since 2018] transparency log watermarking document leak tracing post-quantum receipts
- Query: [ACM DL] cryptographic API detection binaries post-quantum migration inventory crypto-agility
- Finding: Closest found: ArchivioMD (2026 preprint) publishes documents with post-quantum signatures and receipts anchored in a public transparency log, and Fugkeaw et al. (2026, IEEE TCC) build post-quantum tamper-evident logging that correlates logs with access receipts. Neither binds a per-recipient leak-tracing watermark to the receipt or gates key release on verified inclusion/consistency proofs with witnesses; that narrower combination is LeakTrace's gap. Read both in full.

## Still to do before submission
- [ ] Search specifically for *document leak attribution with transparency logs*, *accountable decryption* and *key release gated on log inclusion* before claiming novelty for LeakTrace.
- [ ] Read Hess (2026) and other 2024–2026 CBOM/crypto-discovery tools (several recent ones are preprints only) and compare ECDAT's evaluation against them.

BibTeX for every paper above: `docs/references.bib`.

## 2021+ reference rule (9 Dec 2026)
Keshav's rule: cite papers from 2021 or later; keep a pre-2021 reference only when it is the original source of an algorithm, technology or standard the paper uses. Applied to the paper on 9 Dec 2026 (every new entry checked against OpenAlex/arXiv by DOI or arXiv id; title, authors and year matched).
- **Replaced:** Kyber 2018 → FIPS 203 (2024); Dilithium 2018 → FIPS 204 (2024); SPHINCS+ 2019 → FIPS 205 (2024); Frattolillo 2020 → Frattolillo 2021 and Li et al. 2023; Egele 2013, CogniCrypt 2017, CryptoGuard 2019 → Zhang et al. 2022 (TSE), CamBench 2022, Xia et al. 2025.
- **Dropped (covered by 2021+ refs already cited):** Mosca 2018, Ott 2019; Chor et al. 2000 (journal version of the 1994 original); Pfitzmann–Waidner 1997 (follow-up of the 1996 original).
- **Added where the paper had [CITATION NEEDED]:** RFC 9162 (2021); FIPS 205 for the SLH-DSA-SHA2-256s security category.
- **Kept as original sources:** Merkle 1987; Chor et al. 1994; Boneh–Shaw 1998; Tardos 2008; Pfitzmann–Schunter 1996; Crosby–Wallach 2009; Krawczyk 2010 (HKDF); Charpentier 2011, Bianchi–Piva 2014, Bianchi et al. 2015, Kiayias et al. 2015 (closest prior art named in NOVELTY.md); Melara 2015 (CONIKS); Syta 2016 (witness cosigning); Ryan 2017 (accountable decryption); Backes 2015 (LIME data lineage).
- Printed reference list after the change: 38 entries, 22 from 2021+, 15 pre-2021 originals, 1 undated software entry (CBOMkit). This is a metadata check, not a reading: each new reference still has to be read before submission, and the independent audit's publisher-level verification is still open.

### A quantum result on structured lattices (added 28 Dec 2026, for the paper's section on limits)
- **[anthropic2026galactic]** Anthropic. "Galactic Quasi-Polynomial Quantum Algorithms for Integral and Module Lattices". Preprint, November 2026, not peer reviewed. https://github.com/anthropics/formal-math/tree/main/lattices (read in parts: abstract, limitations, parameter sets, ML-KEM and ML-DSA; proofs not checked)
- **[cirg2026lattices]** Cryptography Incident Review Group. "Initial Assessment of Anthropic's Findings on Lattice Cryptography". 30 November 2026. https://cirg.org/statements/1/ (**read in full**)
- **[nist2026statement]** NIST. "NIST Statement on Implications of Recent Research on Cryptographic Security". 3 December 2026. https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security (**read in full**)
