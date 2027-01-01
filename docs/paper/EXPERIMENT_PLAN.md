# Experiment plan (pre-registration) — LeakTrace + ECDAT

**Status: DRAFT, NOT YET PRE-REGISTERED.** Written 3 Dec 2026 from the paper's own evaluation section by the drafting session (Claude). It becomes a pre-registration only when Keshav freezes it: record the date and the commit hash under "Freeze" below, before any test data, real backup, real capture or cloud measurement is analysed. After the freeze, every change goes into the deviations log with date and reason; nothing is edited silently. Fields marked [Keshav: …] are decisions for the author.

## Freeze
- Frozen on: [Keshav: date] · commit: [Keshav: hash] · ethics/legal prerequisites met: [Keshav: record reference]

Security properties are argued by proof, not by experiment; this plan covers only what is measured.

## Questions and hypotheses
- E1 (watermark decoding, synthetic documents and recipients only): false-accusation rate of the accusation procedure is at most the Tardos bound epsilon for each coalition size c ≤ c0 and each transformation in [Keshav: list, e.g. re-encoding, cropping, print-scan]. Primary outcome: false accusations per accusation; zero observed → report the one-sided 95 % upper bound. Secondary: detection rate and inconclusive rate.
- E2 (log and proofs, no hypothesis): inclusion- and consistency-proof size and verification time against log size (10^3 to 10^7 entries), and the cost of witness co-signing for (n, k).
- E3 (Enterprise Cryptographic Discovery and Analysis Tool): precision and recall of legacy-cryptography findings on a seeded ground-truth corpus of source, binaries and containers. H3: recall is at least 0.9 on seeded findings [Keshav: confirm target]; precision reported. The first real scan (LeakTrace itself) is reported separately and not used to tune the tool.
- E4 (renewal, no hypothesis): time and storage cost of evidence renewal per epoch.

### Proposed additions, 22 Dec 2026 (draft like the rest; Keshav decides before the freeze)
- E1a (naming the wrong person): report the computed upper bound for the committed parameters next to the observed count. Zero observed false accusations alone says little at 10⁻⁶.
- E1b (capacity, before any other watermark experiment): how many independently readable two-version blocks one page carries on screen, after a phone photo, after print and scan. If this is far below the lengths in `docs/paper/generated/accusation_synthetic.md`, embedding direction 5 is rejected. Simulated pilot done 22 Dec 2026 (`docs/paper/generated/page_capacity_synthetic.md`): not rejected for letter shifts. Still to do on real devices: at least two phones, two screens and one printer with scanner, every photo counted, unreadable ones included; and a reader test of whether the marks are noticed.
- E3a: ECDAT on code nobody on the team has seen, labelled by a second person. The seeded set and the call-form set were written with the rules in view and are regression sets. Calls whose algorithm is chosen at run time are scored as their own category (reported as UNRESOLVED, neither hit nor miss).
- E4a (does the inventory matter): inventory planner against a planner that reads only each record's own fields, and against the same planner with the fixed table of constituents. Primary outcome: records lost. **H4, stated so that it can fail:** on an archive that includes records in formats not designed by us, the inventory planner loses fewer records than the record-only planner with the table. If not, part B is reported as engineering.

### The rebuilt paper, 24 Dec 2026 (run before any freeze, so exploratory, and the paper calls them simulations)
- E5 (hidden search): documents that name an innocent person after 1 to 1,000 files, one rule per file against the counted rule; and the attack on a tester that answers with a score. `scripts/search_experiment.py`.
- E6 (cost of a counted comparison): times, sizes and who is reported over 1,000 files, three runs. `scripts/looks_cost.py`.
- E7 (real files): leakers reported after text, PDF, retyping, simulated photo and simulated scan. `scripts/leak_formats_experiment.py`. Ten judgements share one reading; the document is the independent unit.
- **To be registered before it is run:** E8, real photos and prints of marked pages, and E9, people who receive marked copies (docs/PERSONAL_TEST.md, ethics approval first).
- E1, E3 and E4 belong to the later paper.

### After the survey of methods, 1 Jan 2027 (proposals; Keshav decides before the freeze)
Reasons and sources: [METHODOLOGY.md](../METHODOLOGY.md).
- **Every experiment on accusations** reports four outcomes: only leakers named; a leaker and somebody innocent named; only innocent people named; nobody named. Unreadable files are counted apart.
- **E2** was run on 1 Jan 2027 up to 1,000,000 entries (`scripts/log_cost.py`, exploratory). Its pass mark was set before: no inclusion proof needs more than ⌈log₂ n⌉ hashes.
- **E3a**, pass mark: ECDAT fails if its recall or precision is below CBOMkit's and the 95% interval of the difference excludes zero. Projects chosen by a written rule, two people label without seeing tool output, agreement as Cohen's kappa, first run counts, counted per call and per component, projects without cryptography included. At least 23 items on which the tools differ, if the better one is right on 80% of them.
- **E7** was repeated on 1 Jan 2027 with the same seeds, now with the result of every document, intervals over documents, the fourth outcome, and 0 to 50% of the places swapped in steps of 10 instead of one strength. All earlier numbers came out the same. Still exploratory.
- **E8**, 20 documents, three ways (photo of a screen, photo of a print, print and scan), at least 3 phones, 2 screens, 2 printers, conditions spread by a list drawn before the first photo, three separate roles. Pass mark [Keshav: confirm]: scan, at least 18 of 20 single leakers found as file number 1; innocent people named 0 in all ways; photos without a pass mark.
- **E9**: 5 to 10 people show problems, not rates. No share is reported from it without its interval.
- **Number of cases:** `scripts/study_size.py`, calculated before a test, never after.

## Design
- Synthetic documents and synthetic recipients only; no real people (paper's Ethical considerations).
- Seeded corpus built and frozen before the scanner is tuned; the seed list is committed with its hash before E3 runs.
- Hardware and library versions recorded; at least 3 runs per configuration.

## Analysis
- Wilson intervals for rates, over the independent unit (the document, the project, the person), never over repeated judgements of it; bootstrap intervals for times; growth of proof size and time fitted against log size and reported with the fit's residuals.

## Rules common to every analysis
- At least 3 independent runs per cell; 95 % intervals; effect sizes with their intervals; all runs reported, including failed and inconclusive ones.
- No benchmarking crimes (van der Kouwe et al., EuroS&P 2019): same inputs, same hardware class and versions for every system compared; versions and configurations recorded.
- Multiple comparisons: Holm correction across the primary hypotheses of this plan.
- Negative and null results are reported in the paper.

## Deviations log
| Date | Change | Reason | Effect on results |
|---|---|---|---|
