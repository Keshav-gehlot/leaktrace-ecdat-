"""One logged CodeCarbon run (Review 1 sustainability set-up): runs the test suite and the
demo under OfflineEmissionsTracker and appends a row to docs/review1/carbon/emissions.csv.

Offline mode, country IND: no data leaves the machine. Where the machine exposes no power
counters (containers, most VMs) CodeCarbon estimates CPU power from its model table; the
log line says which method it used. This is a set-up test, not the Review 2 baseline.
"""
import subprocess
import sys
from pathlib import Path

from codecarbon import OfflineEmissionsTracker

out = Path(__file__).resolve().parent.parent / "docs" / "review1" / "carbon"
out.mkdir(parents=True, exist_ok=True)
tracker = OfflineEmissionsTracker(project_name="leaktrace-review1-setup", country_iso_code="IND",
                                  output_dir=str(out), log_level="warning", save_to_file=True)
tracker.start()
for cmd in ([sys.executable, "-m", "pytest", "-q"], [sys.executable, "-m", "leaktrace.demo"]):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
kg = tracker.stop()
print(f"emissions: {kg * 1000:.4f} g CO2eq -> {out / 'emissions.csv'}")
