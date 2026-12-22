"""[SYNTHETIC] The letter mark from end to end: Word file, dealers, leaked copies, who is named.

Made-up text and simulated recipients. Every copy is a real Word file put together by the recipient's part of the code,
and the symbols are read back out of the file; with LibreOffice installed, also out of the PDF it makes. There is no phone,
printer or screen in this: how often a letter is misread there is in page_capacity_synthetic.md (simulated).

What the leakers do (they compare their copies and see only letters where these differ):
  mix        take each such letter from one of them at random
  erase      take the shift out of every such letter
  flatten    take the character spacing out of the whole file (one person can do that alone)
About a minute: python scripts/lettermark_experiment.py [--runs 20]
"""
import argparse
import random
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from io import BytesIO
from pathlib import Path
from shutil import which

from leaktrace import lettermark, opening
from leaktrace.accusation import Segment, draw_bias, parameters, threshold_for
from leaktrace.embedding import deal, open_copy, transfer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from page_capacity import WORDS  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "docs" / "paper" / "generated" / "lettermark_synthetic.md"
RATE, RECIPIENTS = 1e-6, 10
TRIALS = 2 * 1000 * 10                  # 1,000 receipts, 10 judged copies (accusation.false_accusation_bound)
SETTINGS = ((1, 0, 512), (1, 0, 1024), (4, 1, 1024))             # dealers, of them dishonest, symbols for each; two leakers
W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def word_file(words):
    """A plain Word file in 11 point with paragraphs of 90 words."""
    look = '<w:rPr><w:rFonts w:ascii="Liberation Serif" w:hAnsi="Liberation Serif"/><w:sz w:val="22"/></w:rPr>'
    body = "".join(f'<w:p><w:r>{look}<w:t xml:space="preserve">{" ".join(words[i:i + 90])}</w:t></w:r></w:p>' for i in range(0, len(words), 90))
    kind = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    out = BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" '
                   'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   f'<Override PartName="/word/document.xml" ContentType="{kind}"/></Types>')
        z.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" '
                   'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", f'<?xml version="1.0" encoding="UTF-8"?><w:document {W}><w:body>{body}</w:body></w:document>')
    return out.getvalue()


def flat(data: bytes) -> bytes:
    return re.sub(rb'<w:spacing w:val="\d+"/>', b"", data)


def run(job):
    """One document, ten recipients, two of them leak. {(what they did, read from): (leakers named, innocents named, unreadable)}"""
    dealers, faulty, length, seed, pdf = job
    rng = random.Random(seed)
    n = dealers * length
    bias = draw_bias(n, 2, rng)
    params = parameters(b"doc", 2, bias, threshold_for(bias, RATE, TRIALS, dealers), dealers, faulty)
    words = [rng.choice(WORDS) for _ in range(n)]
    release, keys = opening.publish(b"doc", word_file(words), n)
    blocks, segments = [], []
    for _ in range(RECIPIENTS):
        dealt = [deal(params, j) for j in range(dealers)]
        shares = [d[1] for d in dealt]
        blocks.append(open_copy(release.package, shares, transfer(keys, [d[0] for d in dealt])))
        segments.append([s.segment for s in shares])
    a, b = blocks[:2]
    copies = {
        "one leaker, nothing done": a,
        "two leakers, mix": [rng.choice(p) for p in zip(a, b)],
        "two leakers, erase": [x if x == y else flat(x) for x, y in zip(a, b)],
        "one leaker, flatten": [flat(x) for x in a],
    }
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        files = {}
        for i, (what, these) in enumerate(copies.items()):
            files[what, "Word file"] = lettermark.assemble(release.skeleton, these)
            Path(tmp, f"{i}.docx").write_bytes(files[what, "Word file"])
        if pdf:
            subprocess.run(["soffice", f"-env:UserInstallation=file://{tmp}/profile", "--headless", "--convert-to", "pdf", "--outdir", tmp,
                            *(f"{tmp}/{i}.docx" for i in range(len(copies)))], check=True, capture_output=True, timeout=100)
            files.update({(what, "PDF"): Path(tmp, f"{i}.pdf").read_bytes() for i, what in enumerate(copies)})
        for (what, form), data in files.items():
            found = release.read(keys, data)
            named = [sum(isinstance(opening.answer(params, j, s, found), Segment) for j, s in enumerate(segs)) > faulty for segs in segments]
            leakers = 2 if what.startswith("two") else 1
            out[what, form] = sum(named[:leakers]), sum(named[leakers:]), found.count(None) / n
    return (dealers, faulty, length), out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=20)
    runs, pdf, t = ap.parse_args().runs, bool(which("soffice")), time.time()
    jobs = sorted(((*s, 100 * i + r, pdf) for i, s in enumerate(SETTINGS) for r in range(runs)), key=lambda j: -j[0] * j[2])
    rows = {}
    with ProcessPoolExecutor() as pool:
        for setting, out in pool.map(run, jobs):
            for key, value in out.items():
                rows.setdefault((SETTINGS.index(setting), key), []).append(value)
    lines = [
        "# [SYNTHETIC] The letter mark from end to end", "",
        f"Generated by `scripts/lettermark_experiment.py --runs {runs}`. Made-up text, {RECIPIENTS} simulated recipients for each document, {runs} documents "
        f"per setting. The code expects two leakers; the threshold keeps the chance of ever naming an innocent at or below {RATE:g} over 1,000 receipts and 10 "
        "judged copies (computed, `accusation.threshold_for`). Letters are moved 0.07 mm each way. Real Word files, PDFs made by "
        "LibreOffice; no phone, screen or printer, and nobody has tested whether readers notice the shifts.", "",
        "| Dealers (dishonest) | Symbols | What the leakers did | Read from | Documents in which a leaker was named | Innocents named | Letters not read |",
        "|---|---|---|---|---|---|---|"]
    for (i, (what, form)), values in sorted(rows.items(), key=lambda r: r[0][0]):
        d, f, n = SETTINGS[i]
        lines.append(f"| {d} ({f}) | {d * n:,} | {what} | {form} | {sum(v[0] > 0 for v in values)} of {len(values)} | {sum(v[1] for v in values)} | "
                     f"{sum(v[2] for v in values) / len(values):.1%} |")
    lines += ["", "The dishonest dealer is allowed for in the threshold and the count, not simulated. \"Flatten\" names nobody by design: without the mark there is "
              "nothing to read, and the answer is \"inconclusive\"."]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[4:]), f"\n{time.time() - t:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
