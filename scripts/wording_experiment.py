"""[SYNTHETIC recipients, real text] The mark made of words from end to end: who is named after a leak.

    python scripts/wording_experiment.py FOLDER     (brown.zip in it: scripts/reworded_experiment.py FOLDER --fetch)

Documents are stretches of the Brown corpus (government and learned texts, 1961). Every place `wording.places` finds is used,
which an owner would not do: some would be struck out, others added. Ten made-up recipients get a copy each. The photos are
simulated (scripts/page_capacity.py) and read with Tesseract; no phone or printer is in this. Rewriting by a person or a
language model is not measured: it removes the mark where it touches it. About three minutes.
"""
import random
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import cv2
import numpy as np
import pypdfium2

from leaktrace import ocr, wording
from leaktrace.accusation import P_ONE, SCALE, score, threshold_for
from leaktrace.extract import text_of

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lettermark_experiment import word_file  # noqa: E402
from page_capacity import CAPTURES, DPI  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "docs" / "paper" / "generated" / "wording_synthetic.md"
DOCUMENTS, WORDS, RECIPIENTS = 12, 4000, 10
RATES = ((1e-3, 2 * 10), (1e-6, 2 * 1000 * 10))     # chance of ever naming an innocent, over 2 x receipts x judged copies
PHOTOS = {"photo of a sharp screen, text recognition": "photo of a sharp screen (page 1900 px tall)",
          "print and scan, text recognition": "print and scan, lone dots kept"}


def texts(folder: Path) -> list[str]:
    with zipfile.ZipFile(folder / "brown.zip") as z:
        raw = " ".join(re.sub(r"(\S+)/\S+", r"\1", z.read(n).decode("latin-1")) for n in sorted(z.namelist()) if re.match(r"c[hj]\d\d$", n.split("/")[-1]))
    plain = re.sub(r"\s+([,.;:?!)])", r"\1", re.sub(r"``|''", '"', " ".join(raw.split())).replace("( ", "("))
    words = plain.replace("<", "").replace("&", "and").split()
    return [" ".join(words[i * WORDS:(i + 1) * WORDS]) for i in range(DOCUMENTS)]


def photographed(pdf: bytes, name: str, rng) -> str:
    out = []
    for page in pypdfium2.PdfDocument(pdf):
        shown = np.ascontiguousarray(page.render(scale=DPI / 72, grayscale=True).to_numpy()).squeeze()
        picture = CAPTURES[name](shown, rng)
        out.append(ocr.read(cv2.imencode(".jpg", picture, [cv2.IMWRITE_JPEG_QUALITY, 90])[1].tobytes()))
    return "\n".join(out)


def one(job) -> tuple[int, dict]:
    n, text = job
    cv2.setNumThreads(1)
    rng, r = np.random.default_rng(n), random.Random(n)
    skeleton, versions = wording.prepare(word_file(text.split()))
    codes = [[r.randrange(2) for _ in versions] for _ in range(RECIPIENTS)]
    make = lambda code: wording.assemble(skeleton, [v[b] for v, b in zip(versions, code)])
    leak, other = make(codes[0]), make(codes[1])
    words = text_of(leak)
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "leak.docx").write_bytes(leak)
        subprocess.run(["soffice", f"-env:UserInstallation=file://{tmp}/profile", "--headless", "--convert-to", "pdf", "--outdir", tmp, f"{tmp}/leak.docx"],
                       check=True, capture_output=True, timeout=100)
        pdf = Path(tmp, "leak.pdf").read_bytes()
    mixed = [r.choice(p) for p in zip(*codes[:2])]
    copies = {
        "text copied, all formatting gone": words,
        "PDF": text_of(pdf),
        "retyped, 1 letter in 100 wrong": "".join(r.choice("etaoinshrdlu") if c.isalpha() and r.random() < .01 else c for c in words),
        **{what: photographed(pdf, name, rng) for what, name in PHOTOS.items()},
        "only the first half": words[:len(words) // 2],
        "two leakers, mixed at random": text_of(make(mixed)),
        "one leaker who knows the list and swaps at random": text_of(make([r.randrange(2) for _ in versions])),
    }
    bias, out = [P_ONE // 2] * len(versions), {}
    limits = [threshold_for(bias, rate, trials) for rate, trials in RATES]
    for what, copy in copies.items():
        found = wording.read(skeleton, versions, copy)
        truth = mixed if what.startswith("two") else None if "knows" in what else codes[0]
        points = [score(bias, c, found) for c in codes]
        leakers = 2 if what.startswith("two") else 1
        out[what] = (found.count(None), sum(a is not None and a != b for a, b in zip(found, truth)) if truth else 0,
                     [any(p > z for p in points[:leakers]) for z in limits], [sum(p > z for p in points[leakers:]) for z in limits])
    return len(versions), out


def main(folder: str) -> None:
    t = time.time()
    with ProcessPoolExecutor(4) as pool:
        got = list(pool.map(one, enumerate(texts(Path(folder)))))
    places = [n for n, _ in got]
    named = " | ".join(f"Leaker named, bound {rate:g}" for rate, _ in RATES)
    lines = ["# [SYNTHETIC recipients, real text] The mark made of words", "",
             f"Generated by `scripts/wording_experiment.py`. {DOCUMENTS} stretches of {WORDS:,} words from the Brown corpus (government and learned texts), "
             f"{min(places)} to {max(places)} places each when every suggestion is used, {RECIPIENTS} simulated recipients. The bounds are on the chance of ever "
             f"naming an innocent: {RATES[0][0]:g} over 10 receipts and 1 judged copy, {RATES[1][0]:g} over 1,000 receipts and 10 judged copies (computed, "
             "`accusation.threshold_for`, one dealer). Photos and scans are simulated. Rewriting by a person or a language model is not measured.", "",
             f"| The leaked copy | Places not read | Read wrongly | {named} | Innocents named |", "|---|---|---|---|---|---|"]
    for what in got[0][1]:
        rows = [o[what] for _, o in got]
        lines.append(f"| {what} | {sum(x[0] for x in rows)} of {sum(places)} | {'-' if 'knows' in what else sum(x[1] for x in rows)} | "
                     + " | ".join(f"{sum(x[2][i] for x in rows)} of {len(rows)}" for i in range(len(RATES)))
                     + f" | {sum(sum(x[3]) for x in rows)} of {len(rows) * (RECIPIENTS - 1) * len(RATES)} |")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[4:]), f"\n{time.time() - t:.0f} s, thresholds for 40 places:", [threshold_for([P_ONE // 2] * 40, *r) / SCALE for r in RATES])


if __name__ == "__main__":
    main(*sys.argv[1:])
