# Ethics, integrity and publication practice

Written 4 Dec 2026 at Keshav's request ("follow all the ethics … all the guidelines and scientific research principles which are used by top institutions to get their papers published").
**Acceptance can never be guaranteed.** What this file guarantees is that nothing a careful reviewer or ethics committee could reject the paper for is left unaddressed through our own fault.

Sources:
- IEEE Author Center policies (see IEEE_AUTHOR_GUIDELINES.md);
- the research-integrity rules this project follows;
- Keshav's SRMIST course 21NTO401T *Scientific Research Principles* (Units 1–5);
- the practices listed in §3, with the references verified as marked.

## 1. Ethics rules (non-negotiable)
1. **No fabrication, falsification or plagiarism (FFP).** No invented data or results; no manipulated, selectively reported or "cleaned" data without a recorded reason; no reused text, figures or ideas without citation, including our own earlier text.
2. **Honest reporting of error.** An honest error that is found is corrected and recorded. Hiding it is misconduct. Negative and null results are reported, not dropped.
3. **Authorship (ICMJE, all four criteria):**
   - substantial contribution;
   - drafting or critical revision;
   - approval of the final version;
   - accountability.

   No gift or ghost authors. Author list and order are agreed **in writing before submission**. TDSC forbids adding co-authors during revision, and TIFS confirms the list at submission. **Needs Keshav:** confirm the author list (and whether a supervisor is a co-author) before any submission.
4. **AI disclosure (IEEE policy).** The Acknowledgments name every AI tool used and what it did: drafting, code, searching, checking, in-project review. Name all of them, not just the main one. No AI is listed as an author.
5. **Conflict of interest.** A COI statement is always included, even "The authors declare no conflict of interest". List funding sources.
6. **Prior and parallel work.** No simultaneous submission. Disclose and cite our own related preprints or conference versions and say what is new. Preprints carry the IEEE notice.
7. **Human subjects.** If any person other than the authors takes part, or their data is used, get approval from SRMIST's Institutional Ethics Committee first, plus informed consent, and name the committee in the paper (IEEE policy).
8. **Privacy and law.** Comply with India's IT Act 2000 and the Digital Personal Data Protection Act 2023 (read 3 Dec 2026 – see LEGAL_NOTES.md; *not legal advice, confirm with the institution*). No personal data in the repo. Use synthetic or consented data only.
9. **Dual-use security research.** Follow the Menlo Report principles:
   - respect for persons;
   - beneficence;
   - justice;
   - respect for law and public interest.

   Work only on systems we own or are explicitly authorised to test. Disclose vulnerabilities to affected vendors **before** publication (coordinated disclosure; a 90-day embargo is the common norm). Describe attacks at the level needed for defence; release no weaponised tooling.
10. **Ethics section in the paper.** Top security venues (e.g. IEEE S&P, USENIX Security) expect an explicit *Ethical considerations* section. Include one even where the journal doesn't require it: authorisation, data handling, disclosure, residual risk.

## 2. Integrity rules (how claims are made)
- Every claim is labelled with how it is known (read-directly / abstract-only / search-summary / repository / reasoning) and its status (proved / computer-assisted / cited / numerical / conjectured). A search summary is never cited as a reading.
- **Novelty is never inferred from a search.** Write: "Searches of X and Y found no earlier statement; Z could not be opened." See NOVELTY.md.
- **Every check must be able to fail.** Each test or verification also covers what has to be refused: forged, altered or incomplete input. Faults are never planted in the program itself (Keshav, 21 Dec 2026). Every number in the paper is copied from a named field of a committed run, never from memory or a rounded display.
- In-project AI review is labelled as such: "An in-project reading by a separate AI session; not an outside review". The paper never says it was independently reviewed unless a person outside the project did it.
- Gates are not bent to fit a submission. If a checklist item fails, the submission waits.

## 3. Practices top research groups use (adopted here)
| Practice | What we do | Reference (verification) |
|---|---|---|
| Method as a whole | Design science, claims that can fail, formative and summative results apart, whole outcome tables: docs/METHODOLOGY.md | sources there, 1 Jan 2027 |
| Hypothesis-driven design | Each RQ has a falsifiable hypothesis (H₀/H₁), IV/DV/controls and a stop condition written **before** the experiment (pre-registration in docs/paper/EXPERIMENT_PLAN.md) | SRMIST 21NTO401T Unit 3–4 notes |
| Fisher's principles | Replication (≥3 independent runs; no pseudoreplication), randomised run order, blocking of nuisance factors | Unit 4 notes |
| Statistics reporting | State n and what it counts; say whether ± is SD/SE/CI (prefer 95 % CI); effect sizes; plot individual points; correct for multiple comparisons; power analysis where possible | Unit 4 notes |
| No benchmarking crimes | Fair baselines tuned equally, same hardware and inputs, report all workloads (not a favourable subset), report variance, no "% improvement" without absolute numbers | van der Kouwe et al., "SoK: Benchmarking Flaws in Systems Security", IEEE EuroS&P 2019, doi:10.1109/EuroSP.2019.00031 (verified, OpenAlex) |
| ML pitfalls in security | No data snooping or leakage, realistic class balance, time-aware splits, appropriate baselines and metrics, lab-only vs real-world claims kept apart | Arp et al., "Dos and Don'ts of Machine Learning in Computer Security" (USENIX Security 2022, read in extracts on 1 Jan 2027; preprint arXiv 2010.09470) |
| Temporal/spatial bias | Train strictly before test in time; realistic test distribution | Pendlebury et al., "TESSERACT", arXiv 1807.07838 (verified, OpenAlex; USENIX Security 2019 – venue to confirm) |
| ICT research ethics | Menlo principles applied in §1.9 | Dittrich & Kenneally, *The Menlo Report* (US DHS, 2012; SSRN version doi:10.2139/ssrn.2445102, 2014 – verified, OpenAlex) |
| Threats to validity | Internal, external, construct and statistical-conclusion validity each discussed, with what was done about them | Unit 4 notes |
| Artifact / open science | Public repo, tagged release, pinned dependencies, one-command reproduction, data or synthetic generator, README mapping every table/figure to the script that makes it; archive with a DOI at submission and check the downloaded archive | ACM/USENIX artifact-evaluation practice; IEEE Code Ocean/DataPort (IEEE_AUTHOR_GUIDELINES.md) |
| Interpretation discipline | Observation kept separate from inference. Wording scale "consistent with < suggests < supports < demonstrates"; never "proves" for empirical results. Correlation is not causation. No HARKing | Unit 4 notes |
| Writing | IMRaD structure. Abstract per journal rules. Problem → gap → contribution → evidence in the introduction. Every figure self-explanatory. References via IEEE style, all checked to exist and not be retracted | Unit 5; IEEE Reference Guide |
| Internal mock review | Before submission: a constructive reading, then an adversarial "reject-reasons" reading by a fresh session (labelled as in-project), then fixes read by someone else. **A human reader, ideally the supervisor, before submission is strongly recommended.** | research-integrity rules |
| Cover letter and response letter | Cover letter states the contribution, novelty against closest work, related prior submissions and suggested or opposed reviewers. Revisions answer every reviewer point: concern → response → change with page/line | IEEE journal practice |
| Plagiarism check | Run a similarity check (SRMIST provides one: Turnitin/iThenticate or UGC Shodh Shuddhi) before submission; target low overlap outside references and methods boilerplate | Unit 2 notes; UGC 2018 regulations |

## 4. Project-specific ethics
- **Accusation risk.** A watermark or fingerprint links a leaked document to a person. A false match could harm an innocent recipient. The decoder must report **inconclusive** rather than guess, error rates must be measured, and the paper must state that attribution is evidence for investigation, not proof of guilt.
- **Privacy of recipients.** Session receipts and logs record who accessed what. Minimise what is logged, state retention, and treat the log as personal data (DPDP Act 2023).
- **Surveillance dual use.** Discuss the risk of misuse for monitoring employees or whistleblowers in the ethics section, along with the threat-model limits (open question (i)/(ii) in NOVELTY.md).
- **Cryptography claims.** Claim post-quantum properties only as far as the cited standards (FIPS 203/204/205) and proofs carry them. No "quantum-proof" wording.
- **ECDAT scanning** runs only on our own code and containers, or open-source projects whose licence allows analysis. Findings in third-party projects are reported privately to the maintainers first.
- **No confidential documents in the public repo.** The external assessment PDF was purged from history on 4 Dec 2026; GitHub's cached copy still needs a GitHub Support request (Keshav).
