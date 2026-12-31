# Submission checklist — IEEE WIFS 2027 first, then IEEE TIFS (TIFS rules: docs/paper/IEEE_AUTHOR_GUIDELINES.md)

Acceptance can't be guaranteed; this list covers what reviewers reject papers for.

- [x] Target venue: IEEE TIFS (Keshav: all papers to IEEE, 4 Dec 2026); single-anonymized review, so no anonymisation
- [ ] IEEEtran journal template, 10-pt; **full version ≤11 pages** (TIFS allows 13 at first submission, 16 revised), references included; supplementary ≤6 pages
- [ ] WIFS 2027 call read when it appears: deadline, page limit (six in 2026), template, EDICS, whether an extended journal version is allowed
- [ ] A cryptographer has checked the two definitions, Proposition 1, Theorem 2 and the step from the game to the protocol
- [ ] Condensed six-page version builds from the same source (`\longonly`/`\shortonly`); page counts of both builds recorded – docs/paper/PAPER_LENGTH_PLAN.md
  - Build 21 Dec 2026 (Charpentier credit, transcript finding, Receipts paragraph set to ML-DSA-87 / ML-KEM-1024): full 5 pages, condensed 5 pages, 0 undefined citations, 1 overfull line (the same 6.8 pt line).
  - Build 20 Dec 2026 (after the ML-DSA-87 / ML-KEM-1024 threat-model edit): full 5 pages, condensed 5 pages (draft; both still below target), 0 undefined citations, 1 overfull line (6.8 pt, lines 116–126, already present before this edit).
- [ ] Abstract 150–250 words, no abbreviations, equations or references; EDICS chosen
- [ ] AI-generated content disclosed in Acknowledgments (system, sections, how used)
- [ ] Ethics: every rule in ETHICS_AND_INTEGRITY.md §1 met; *Ethical considerations* section in the paper (authorisation, data, disclosure, residual risk)
- [ ] Author list and order agreed in writing (ICMJE); COI statement; AI-use statement naming every tool
- [ ] Coordinated disclosure done for any vulnerability or blind spot found (dates recorded), or N/A stated
- [ ] Pre-registered hypotheses and analysis plan before experiments; ≥3 independent runs; 95 % CIs and effect sizes; no benchmarking crimes
- [ ] Similarity check (Turnitin/iThenticate via SRMIST) run on the final PDF
- [x] Claim audit of abstract, introduction and conclusion: CLAIM_AUDIT_2026-12-31.md (in-project AI reading)
- [ ] Internal constructive + adversarial reading (labelled in-project) done and fixes re-read; human reader (supervisor) before submission
- [ ] Legal points in LEGAL_NOTES.md confirmed in writing by SRMIST legal cell or guide (Keshav)
- [ ] Supervisor review reply recorded in SUPERVISOR_REVIEW.md (decision + must-fix list) (Keshav)
- [ ] Artifact: tagged release, pinned deps, one-command reproduction, figure/table → script map, DOI archive downloaded and checked
- [ ] Novelty stated against closest work (TIFS rejects "straightforward combinations" without review) – docs/NOVELTY.md
- [ ] Problem and threat model stated precisely (adversary powers, trust in log operator, witnesses, key holder)
- [ ] Gap stated against the closest prior work in docs/REFERENCES.md, with citations verified
- [ ] Every security claim either proved, argued under a named assumption, or tested; nothing claimed beyond evidence
- [ ] Implementation public (this repo) with tagged release and reproducible instructions
- [ ] Evaluation: correctness tests, performance (proof size/time vs log size), ECDAT precision/recall on seeded ground truth, all with real measured numbers
- [ ] Baselines compared (e.g. plain CT-style log, non-PQ signatures)
- [ ] Limitations and ethics section
- [ ] All references verified (DOI/arXiv) – no [CITATION NEEDED] left
- [ ] Internal adversarial review done before submission

## Recorded 3 Dec 2026
- Page counts: full 5, condensed 5 (IEEEtran journal; rebuilt 9 Dec 2026 after the reference update).
- 2021+ reference rule (Keshav, 9 Dec 2026): applied 9 Dec 2026 – 22 of 38 printed references from 2021+, 15 pre-2021 kept as original sources, 1 undated software entry; see docs/REFERENCES.md. New references are metadata-checked only, not yet read in full.
- Abstract 215 words (TIFS 150–250); symbols and the ECDAT abbreviation removed from the abstract on 3 Dec 2026.
- Pre-registration: EXPERIMENT_PLAN.md drafted 3 Dec 2026; not frozen (Keshav fills the [Keshav: …] fields, then records date + commit).

## Recorded 24 Dec 2026
- Page counts: full 5, condensed 5 (both rebuilt, no undefined citations or references). The two versions still have the same length; the condensed target is 7–8 pages.
- Abstract: about 235 words, still without abbreviations or equations; its last sentence now says what the prototype covers.
- Results in the paper come only from `scripts/paper_stats.py`; the one result so far is synthetic and stamped.

## Recorded 25 Dec 2026
- Page counts: full 8, condensed 8 (rebuilt after the deadline-only baseline; no undefined citations or references).

## Recorded 24 Dec 2026, rebuilt paper
- Page counts (1 Jan 2027, after three works that could not be read were taken out and Cheval et al. and ZK-Bind added): full 8, condensed 6; no undefined citations, no line too long.
- Page counts (31 Dec 2026, after the claim audit: conditions in the conclusion, fair baselines in Section VII-B, Dao et al.): full 8, condensed 6; no undefined citations, no line too long. The condensed version lost one of three sources for schemes without an arbiter and a few sentences that repeat Table V.
- Page counts (30 Dec 2026, after reading Opal and Huang et al. further, and VOW): full 8, condensed 6; no undefined citations, no line too long.
- Page counts (29 Dec 2026, after Opal, the requirement of Huang et al., the growth of the rule and the classical lattice algorithms): full 8, condensed 6; no undefined citations, no line too long. The condensed version lost its paragraph on logs, whose sources Section IV cites anyway.
- Page counts (28 Dec 2026, after the paragraph on a break of the lattice schemes and the registry for agent skills): full 8, condensed 6; no undefined citations, no line too long. Seven sentences were shortened for the condensed version.
- Page counts (26 Dec 2026): full 8, condensed 6 (IEEE conference layout, references included); no undefined citations, no line too long. Before Section V-E was added (24 Dec 2026): 7 and 6.
- Still marked in the PDF for Keshav: department and co-authors, cryptographer's check, ethics confirmation, funding and conflicts of interest.
- The [SYNTHETIC] stamps stay until real photos, prints and people are measured.
