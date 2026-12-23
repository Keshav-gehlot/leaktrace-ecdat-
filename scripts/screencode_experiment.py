"""How often the code on a look-only page (screencode.py) is found again, in simulated screenshots and photos.

    python scripts/screencode_experiment.py [pages per kind]      # needs opencv-python-headless and Tesseract, a minute per page and kind

The captures are the simulations of page_capacity.py: no real phone, screen or printer. Every page is one that viewer.py
draws from the project's own documents, for another person and log entry each time. 10,000 codes count as given out."""

import io
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import cv2
import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
import page_capacity as pc  # noqa: E402
from leaktrace import ocr, screencode, viewer  # noqa: E402

KEY = b"experiment only" * 4
GIVEN = 10_000
CODES = screencode.Issued({screencode.code(KEY, i): i for i in range(GIVEN)})
TEXTS = [p for p in sorted((ROOT / "docs").glob("*.md")) if p.stat().st_size > 9000]


def part(img, rng, w, h):
    """A piece of the page without the two lines below it."""
    y, x = rng.integers(0, img.shape[0] - viewer.FOOT - h), rng.integers(0, img.shape[1] - w)
    return img[y:y + h, x:x + w]


chat = lambda img: pc.jpeg(pc.shrink(img, 1600), 70)
KINDS = {
    "screenshot": lambda p, r: p,
    "screenshot, sent by a chat (1,600 px, JPEG 70)": lambda p, r: chat(p),
    "piece of a screenshot, 800 x 600": lambda p, r: part(p, r, 800, 600),
    "piece of a screenshot, 600 x 400": lambda p, r: part(p, r, 600, 400),
    "photo of the whole page, 1,900 px high on the screen": lambda p, r: pc.screen_photo(p, r, 1900),
    "photo of the whole page, 1,000 px high on the screen": lambda p, r: pc.screen_photo(p, r, 1000),
    "photo of a piece at the size the console shows": lambda p, r: pc.screen_photo(part(p, r, 880, 1244), r, 1000),
    "the same photo, sent by a chat": lambda p, r: chat(pc.screen_photo(part(p, r, 880, 1244), r, 1000)),
    "the same photo through a scanner app": lambda p, r: pc.clean(pc.screen_photo(part(p, r, 880, 1244), r, 1000)),
    "print and scan": lambda p, r: pc.print_scan(p, r),
}


def one(job):
    kind, n = job
    rng = np.random.default_rng(1000 * list(KINDS).index(kind) + n)
    index, source = int(rng.integers(0, GIVEN)), TEXTS[n % len(TEXTS)]
    page, *_ = viewer.draw(source.read_bytes(), "a.txt", 1 + n // len(TEXTS))
    shown = viewer.stamp(page, *viewer.labels(f"Person {n}", n, 1.8e9 + 1e5 * n, index, screencode.code(KEY, index)))
    seen = KINDS[kind](np.array(Image.open(io.BytesIO(shown)).convert("L")), rng)
    file = cv2.imencode(".png", seen)[1].tobytes()
    start = time.monotonic()
    line = screencode.find(ocr.read(file), CODES)
    hits = line or screencode.read(file, CODES)
    return kind, hits == {index}, bool(line), bool(hits - {index}), time.monotonic() - start


def main(pages: int) -> None:
    jobs = [(k, n) for k in KINDS for n in range(pages)]
    with ProcessPoolExecutor(3) as pool:
        got = list(pool.map(one, jobs, chunksize=2))
    print("| Picture | code found | of these in the line below the page | wrong code | longest, s |\n|---|---|---|---|---|")
    for k in KINDS:
        r = [x for x in got if x[0] == k]
        print(f"| {k} | {sum(x[1] for x in r)} of {len(r)} | {sum(x[2] for x in r)} | {sum(x[3] for x in r)} | {max(x[4] for x in r):.0f} |")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 6)
