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

## Design
- Synthetic documents and synthetic recipients only; no real people (paper's Ethical considerations).
- Seeded corpus built and frozen before the scanner is tuned; the seed list is committed with its hash before E3 runs.
- Hardware and library versions recorded; at least 3 runs per configuration.

## Analysis
- Wilson intervals for rates; bootstrap intervals for times; growth of proof size and time fitted against log size and reported with the fit's residuals.

## Rules common to every analysis
- At least 3 independent runs per cell; 95 % intervals; effect sizes with their intervals; all runs reported, including failed and inconclusive ones.
- No benchmarking crimes (van der Kouwe et al., EuroS&P 2019): same inputs, same hardware class and versions for every system compared; versions and configurations recorded.
- Multiple comparisons: Holm correction across the primary hypotheses of this plan.
- Negative and null results are reported in the paper.

## Deviations log
| Date | Change | Reason | Effect on results |
|---|---|---|---|
