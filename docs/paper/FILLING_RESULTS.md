# Results register

Every number the paper will quote, the script that produces it, and its status. A value is typed into the paper only through generated files (convention agreed 20 Dec 2026).

How a number reaches the paper: experiment script → committed data in `generated/` → `python scripts/paper_stats.py` → `generated/results.tex`, which redefines the `\Res…` macros of `results_defaults.tex`. Without it every macro prints "[not measured]". The [SYNTHETIC] stamp is written by the same script. `--check` (run by the test suite) fails when the paper's numbers and the data differ.

| Paper value | Produced by | Output | Status |
|---|---|---|---|
| Renewal strategies: links, content reads, signatures, uncovered record-years | `scripts/renewal_experiment.py --records 300 --seeds 3` | `docs/paper/generated/renewal_synthetic.{md,csv}` → `results.tex` (in the paper: Table II and Section VIII-A) | synthetic (illustrative deadlines); mean and 95% t-interval over 3 archives |
| Integration run: inventory → affected evidence → renewal → check | `scripts/integration_experiment.py --records 200` | `docs/paper/generated/integration_synthetic.md` | synthetic (illustrative deadline, simulated key compromise); shows the parts work together, not a paper result |
| ECDAT precision / recall on the seeded set | `ecdat.cbom.precision_recall` via the test suite | test output | synthetic regression floor, not an accuracy claim |
| Test counts, planted faults | `scripts/review1_testcases.py`, mutation runs recorded in AUTOPILOT.md | `docs/review1/test_cases.md` | measured |
| Attribution accuracy, collusion resistance, watermark robustness | not built | — | not measured |
| ECDAT vs IBM CBOMkit | not built | — | not measured |
