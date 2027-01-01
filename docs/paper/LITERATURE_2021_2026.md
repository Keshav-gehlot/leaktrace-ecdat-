# Literature from 2021 to 2026 in the paper

*State of 2 January 2027. Kept by the drafting AI (Claude) from the reading notes in `docs/REFERENCES.md` and `docs/NOVELTY.md`; not a systematic review.*

★★★ decides whether the claim holds · ★★ used in an argument · ★ background or a standard.
"Record only" means that title, authors and year were checked in a database and the text was **not** read.

| | Work | How far read | What it is needed for |
|---|---|---|---|
| ★★★ | Karim et al., Opal (arXiv 2612.20280), 2026 `karim2026opal` | Sections 1 to 7, Appendices B, E, G; not C, D, F | Closest in purpose: counts what a dishonest owner does in front of the verifier. What the owner does alone stays hidden |
| ★★★ | Chettupalli and Dingari, registry for agent skills (arXiv 2611.40028), 2026 `chettupalli2026skills` | Sections 1 to 5, 7.4, 7.5, 8, Appendices B, G; rest in extracts | Closest in structure: hidden tests, every started attempt counts, one error over all |
| ★★★ | Karim et al., ZK-Trace (IEEE TAES), 2026 `karim2026zktrace` | extracts (early access, closed) | States the open problem: repeated investigations need a separate total budget |
| ★★★ | Huang, Abbasi and Reiter (arXiv 2612.21343), 2026 `huang2026misalignment` | Sections 1 to 8, Appendices B and C in parts | Asks that a claimant does not report favourable results only; gives no way to notice it |
| ★★★ | Tian and Ramdas, online familywise error, 2021 `tian2021fwer` | extracts | The principle behind our rule: stricter with each test |
| ★★★ | VanderPlas et al., hidden multiple comparisons (PNAS), 2024 `vanderplas2024` | extracts | The problem in forensics, and the advice to report the number |
| ★★ | Dao et al., Are AI Watermarks Valid? (arXiv 2611.41706), 2026 `dao2026valid` | abstract, definition of PAC-validity, recommendations | An error that holds on average over keys need not hold for the key in use; our definition covers one draw and all files |
| ★★ | Luan et al., VOW (arXiv 2604.27666), 2026 `luan2026vow` | abstract and extracts | An auditor cannot test alone; assumes an honest auditor |
| ★★ | Duan et al., PVMark (USENIX Security), 2026 `duan2026pvmark` | extracts | Proves that one detection ran correctly, not how often |
| ★★ | Liu et al., False Claims against Model Ownership Resolution, 2023 `liu2023falseclaims` | extracts | A dishonest accuser of AI models |
| ★★ | Ramdas et al., anytime-valid inference, 2023 `ramdas2023anytime` | extracts | Alternative way to keep one error over many tests |
| ★★ | Cohen et al., watermarks for many adaptive users, 2024 `cohen2024adaptive` | extracts | Adaptive users of text watermarks |
| ★★ | Li et al., ZK-Bind (arXiv 2612.28856), 2026 `li2026zkbind` | extracts: threat model, grinding game, theorem on grinding, attack results | A dishonest provider who tries many nonces on one given text. Many texts are not part of its game |
| ★★ | Cheval, Moreira and Ryan, transparency protocols (IEEE EuroS&P), 2023 `cheval2023transparency` | extended version (arXiv 2303.04500): abstract, Section II, model of transparent decryption and its security property, conclusion | Log first, answer second: a trustee decrypts if and only if the log's proof is right |
| ★★ | Meißner et al., PeQES (ACM SAC), 2021 `meissner2021peqes` | in full (authors' version, arXiv 2103.05544) | A registered analysis that runs once, also against dishonest researchers, because only trusted hardware can read the data. Our owner has the data |
| ★ | Bacon et al., EvidenceTree (arXiv 2612.02770), 2026 `bacon2026evidencetree` | extracts | A ledger of automated experiments |
| ★ | Hicks, log-based transparency (arXiv 2305.01378), 2023 `hicks2023sok` | extracts | Background on transparency logs |
| ★ | Abdelnabi and Fritz, AWT (IEEE S&P), 2021 `abdelnabi2021awt` | extracts | Example of a learned text mark |
| ★ | Yoo et al., multi-bit text watermark (ACL), 2023 `yoo2023multibit` | extracts | Example of a learned text mark |
| ★ | Frattolillo, buyer and seller watermarking with a blockchain, 2021 `frattolillo2021` | Sections 4.2 to 4.4, 5 (assumptions, analysis in parts) and the conclusion | A ledger of purchases; the seller searches its database alone, then a trusted judge compares one purchase |
| ★ | Quantum algorithms for module lattices (preprint), 2026 `anthropic2026galactic` | abstract, limits, parameter sets; proofs not read | Section on limits |
| ★ | Cryptography Incident Review Group, assessment, 2026 `cirg2026lattices` | in full | Section on limits |
| ★ | NIST, statement of 3 December 2026, 2026 `nist2026statement` | in full | Section on limits |
| ★ | Gao, Han and Hu (arXiv 2610.11254), 2026 `gao2026subexponential` | abstract | Section on limits |
| ★ | RFC 9162, Certificate Transparency 2.0, 2021 `rfc9162` | the parts on tree hashes and proofs, which the code follows | The log |
| ★ | FIPS 203, ML-KEM, 2024 `fips203` | used; NIST's test vectors pass | Delivery of codewords |
| ★ | FIPS 204, ML-DSA, 2024 `fips204` | used; NIST's test vectors pass | Signatures |
| ★ | Coq 8.18.0, 2023 `coq2023` | program, used | The proofs |

28 works. None is known by its record only any more.

**Taken out of the paper on 1 January 2027, because the text could not be read here:**
- Li et al., accountable decryption (IEEE TIFS 2025, `li2024accdec`). The authors' open slides describe trusted hardware that makes its evidence while it gives out the key, so the work does not clearly support "log first, answer second". Cheval et al. say exactly that and are cited instead.
- Li et al., watermarking with a blockchain (2024, `li2023wmchain`) and Chen et al., encrypted watermark commitments (2026, `chen2026wmcommit`). Frattolillo 2021 serves as the example.

All three stay in `docs/NOVELTY.md` as known earlier work. Whoever has access through the library should still read them, Chen et al. first.

**Older, but closest or original:** Kuribayashi and Funabiki 2019 (read in full; still the closest scheme), Charpentier et al. 2011 (in full), STAR 2019 (design and threat model), Meerwald and Furon 2012 and Laarhoven et al. 2013 and 2014 (extracts), National Research Council 1996 (recommendation 5.1).

**Not searched:** Scopus and Web of Science. The queries are ready in `SEARCH_SCOPUS_WOS.md`.
