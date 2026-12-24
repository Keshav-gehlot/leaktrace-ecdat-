# Results register

Every number the paper will quote, the script that produces it, and its status. A value is typed into the paper only through generated files (convention agreed 20 Dec 2026).

How a number reaches the paper: experiment script → committed data in `generated/` → `python scripts/paper_stats.py` → `generated/results.tex`, which redefines the `\Res…` macros of `results_defaults.tex`. Without it every macro prints "[not measured]". The [SYNTHETIC] stamp is written by the same script. `--check` (run by the test suite) fails when the paper's numbers and the data differ.

| Paper value | Produced by | Output | Status |
|---|---|---|---|
| Renewal strategies: links, content reads, signatures, uncovered record-years | `scripts/renewal_experiment.py --records 300 --seeds 3` | `docs/paper/generated/renewal_synthetic.{md,csv}` → `results.tex` (in the paper: Table III and Section IX-A) | synthetic (illustrative deadlines); mean and 95% t-interval over 3 archives |
| Innocent people named after 1, 10, 100 and 1,000 compared files, one rule against counted comparisons; made-up files that fit a chosen person | `scripts/search_experiment.py --write` | `docs/paper/generated/search_synthetic.{md,csv}`, `search_framing.csv` → `results.tex` (Table I and Section VI) | synthetic people and files, 1,000 documents |
| Places a document needs, by the number of the comparison | the same | `docs/paper/generated/search_price.csv` → `results.tex` (Section VI) | calculated from the rule, not a measurement |
| Error limit over a whole search: 0.873 + 0.111 in 1,000 | `scripts/personal_proof.py` | output; `proofs/Numbers.v` (`wrong_report`) | proven counting, machine-checked, not reviewed outside the project; typed by hand in Theorem 1 |
| Integration run: inventory → affected evidence → renewal → check | `scripts/integration_experiment.py --records 200` | `docs/paper/generated/integration_synthetic.md` | synthetic (illustrative deadline, simulated key compromise); shows the parts work together, not a paper result |
| Record-only planner against the inventory planner, one component at risk at a time | `scripts/planner_baselines.py --records 200` | `docs/paper/generated/planner_baselines_synthetic.md` | synthetic (illustrative deadline); the two tie for every algorithm a receipt names |
| Leakers caught, by code length, coalition size and flipped symbols, with wrong accusations capped at 1e-6 | `scripts/accusation_experiment.py --runs 200` | `docs/paper/generated/accusation_synthetic.md` | synthetic symbols; no document, watermark or decoder |
| Two-version positions per text page, misread rate per simulated capture, pages needed | `scripts/page_capacity.py` (needs numpy, pillow, opencv-python-headless) | `docs/paper/generated/page_capacity_synthetic.md` | synthetic captures; real photos not measured, visibility not judged, removal not measured |
| Letter shift kept by Word and PowerPoint files after layout in LibreOffice; positions per page by file type | `scripts/format_capacity.py FILES...` (needs LibreOffice, pypdfium2) | `docs/paper/generated/format_capacity.md` | measured; Microsoft Office not tested; page counts come from public test files (Apache POI, pypdf), not from office documents |
| ECDAT precision / recall on the seeded set | `ecdat.cbom.precision_recall` via the test suite | test output | synthetic regression floor, not an accuracy claim |
| Test counts | `scripts/review1_testcases.py` | `docs/review1/test_cases.md` | measured |
| Upper bound on naming an innocent recipient | `accusation.false_accusation_bound` | computed from the committed parameters | proven bound (standard argument, not reviewed outside the project), not a measurement |
| Attribution accuracy on real documents, watermark capacity and robustness on real devices | not built (reader for real photos: `scripts/page_capacity.py read`) | — | not measured |
| ECDAT vs IBM CBOMkit on CBOMkit's own rule tests and our fixtures | `scripts/compare_cbomkit.py` | `docs/ECDAT_VS_CBOMKIT.md` | measured 22 Dec 2026; not for the paper's accuracy table: ECDAT's rules were extended with those files in view |
| ECDAT vs IBM CBOMkit on independently labelled code | not built | — | not measured |
| Letter mark end to end: leaker named, innocents named, letters not read | `scripts/lettermark_experiment.py --runs 20` | `docs/paper/generated/lettermark_synthetic.md` | synthetic (made-up text, simulated recipients; Word files and LibreOffice PDFs, no photo or print) |
| Mark made of words: leaker named, innocents named, places not read | `scripts/wording_experiment.py FOLDER` | `docs/paper/generated/wording_synthetic.md` | synthetic recipients on real English text; photos and scans simulated; not in the paper |
| Hints at rewritten text | `scripts/reworded_experiment.py FOLDER --fetch` | `docs/REWORDED_TEXT.md` | measured 23 Dec 2026 on public English texts; settings chosen on some of them, marked there; not in the paper |
