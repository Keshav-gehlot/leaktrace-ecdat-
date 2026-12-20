# Carbon measurement set-up (Review 1)

**Tool:** CodeCarbon 3.3.3 (`pip install codecarbon`), offline mode, country IND (India grid intensity); no data leaves the machine.
**Test run:** `python scripts/carbon_run.py` ran the full test suite and the demo under `OfflineEmissionsTracker` and logged one row in `emissions.csv`:
20 Dec 2026, 1.66 s, 0.0036 g CO₂eq, 5.4 × 10⁻⁶ kWh.

**Caveat:** this run was on a cloud container with no CPU power counters (RAPL), so CodeCarbon estimated CPU power from CPU load. Repeat the run on the team laptop (with RAPL where available) for the Review 2 baseline; that baseline is what later sprints are compared against.
