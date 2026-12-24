"""The code on a page that somebody may only look at (viewer.py), and how it is found again in a photo of that page.

Every time somebody looks at a document there is one log entry, and its pages carry one code, such as TRFU-KFXR-CHKA:
large and faint across the page and once below it. When a photo or screenshot of the page is handed in, the code leads to
that log entry, so to who was shown the page and when.

The code is a keyed hash of the number of the log entry. Nobody without the server's key can work out the code of another
person's view, so a made-up picture gives itself away unless its maker has seen such a page or runs the server. Anybody
who has seen one can copy its code onto another picture. A code found is therefore a lead to check, not proof, and a
code that was cut off, painted over or washed out by a scanner app is gone.

Text recognition makes mistakes, so what was read is compared with the codes that were given out. To anybody without the
key a code is 12 letters drawn at random from 17, whatever the text says, so the chance that a code nobody showed agrees
with the text in so many letters can be computed. A code counts when that chance, added up over every code that was given
out and every place in the text, is below CHANCE. Half of CHANCE is for the text as it was read, half for the text with
one letter left out or one put in, because that is how text recognition often goes wrong.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import math
import os
import re
import subprocess
import time
from collections import defaultdict
from itertools import combinations

from . import ocr

LETTERS = "ACEFHJKLMNPRTUWXY"       # no two that look alike in a poor photo, and no digits
LONG = 12
CHANCE = 1e-4                       # of a wrong hit, for every text that is searched
PLACES = 1500                       # in one text; the ones with a dash first, as in a code
TRIES = ((2400, 0.3, 0), (2400, 0.5, 0), (1800, 0.3, 0), (3000, 0.5, 0), (2400, 0.3, 90), (2400, 0.3, 270))
# the longest side when it is read, how dark something is that counts as text of the page (1 is ink), degrees it is turned
SECONDS = 40


def code(key: bytes, log_index: int) -> str:
    n = int.from_bytes(hmac.new(key, b"leaktrace/screencode/v1" + log_index.to_bytes(8, "big"), hashlib.sha384).digest()[:16], "big")
    out = ""
    for _ in range(LONG):
        n, r = divmod(n, len(LETTERS))
        out += LETTERS[r]
    return "-".join((out[:4], out[4:8], out[8:]))


class Issued:
    """The codes that were given out, by the pairs of letters in them."""

    def __init__(self, codes: dict[str, int]):
        self.codes = {c.replace("-", ""): i for c, i in codes.items()}
        self.at: dict[tuple[int, str], list[str]] = defaultdict(list)
        for c in self.codes:
            for j in range(LONG - 1):
                self.at[j, c[j:j + 2]].append(c)

    def __len__(self) -> int:
        return len(self.codes)


def issued(c) -> Issued:
    """Every code that was given out and whose log entry still says to whom."""
    if not c.master_key:
        return Issued({})
    rows = c.db.q("SELECT idx, detail FROM events WHERE kind='document.released' AND erased=0 AND detail LIKE ?", ('%"view:%',))
    return Issued({code(c.master_key, i): i for i, d in rows if json.loads(d).get("session_id", "").startswith("view:")})


def _places(text: str) -> tuple[list[str], list[str]]:
    """Every run of 12 letters a code could stand at, as read, and with one letter more or less; '.' and '?' are letters
    that could not be read."""
    if len(text) < 40:
        text = text.upper()
    lines = [run for line in text.splitlines() for run in re.split(r"[^A-Z?\s\u2013\u2014-]+", line)]
    runs = [re.sub("[^A-Z.]", "", r.replace("?", ".")) for r in sorted(lines, key=lambda r: not re.search("[-\u2013\u2014]", r))]
    out: tuple[dict[str, None], dict[str, None]] = {}, {}
    for x in runs:
        changed = [y for i in range(1, len(x)) for y in (x[:i] + "." + x[i:], x[:i] + x[i + 1:])] if 7 <= len(x) <= 24 else []
        for seen, kinds in zip(out, ([x], changed)):
            for y in kinds:
                y = "." * (LONG - 7) + y + "." * (LONG - 7)
                for i in range(len(y) - LONG + 1):
                    if len(seen) < PLACES and LONG - (piece := y[i:i + LONG]).count(".") >= 7:
                        seen[piece] = None
    return list(out[0]), [x for x in out[1] if x not in out[0]]


def _agree(piece: str, whole: str) -> int:
    return sum(a == b for a, b in zip(piece, whole))


def _chance(pieces: tuple[str, ...], whole: str) -> float:
    """How likely a random code agrees in at least as many letters with one of these pieces."""
    left = [1.0]                                                    # left[n]: the chance of n letters so far
    for j in range(LONG):
        p = len({x[j] for x in pieces} - {"."}) / len(LETTERS)
        left = [a * (1 - p) + b * p for a, b in zip([*left, 0.0], [0.0, *left])]
    return sum(left[sum(any(x[j] == whole[j] for x in pieces) for j in range(LONG)):])


def find(text: str, codes: Issued) -> set[int]:
    """The log entries whose code is in a text that a person typed or a program recognised."""
    out = set()
    for places in _places(text) if codes else ():
        near: dict[str, set[str]] = defaultdict(set)
        for x in places:
            for j in range(LONG - 1):
                for whole in codes.at.get((j, x[j:j + 2]), ()):
                    if _agree(x, whole) >= 5:
                        near[whole].add(x)
        for whole, pieces in near.items():
            best = sorted(pieces, key=lambda x: (-_agree(x, whole), x))[:6]
            if any(_chance(some, whole) * math.comb(len(places), n) * len(codes) < CHANCE / 6 for n in (1, 2, 3) for some in combinations(best, n)):
                out.add(codes.codes[whole])
    return out


def _faint(grey, text: float = 0.3):
    """What is only a little darker than the paper around it, in black. Where the text of the page stood, what is around it goes on."""
    from PIL import Image, ImageChops, ImageFilter, ImageMath
    small = grey.resize((max(1, grey.width // 8), max(1, grey.height // 8)), Image.Resampling.BOX)
    paper = small.filter(ImageFilter.MaxFilter(5)).filter(ImageFilter.GaussianBlur(4)).resize(grey.size, Image.Resampling.BICUBIC)
    darker = ImageChops.subtract(paper, grey)
    counts, ink, dots = darker.histogram(), 255, 0
    while ink > 90 and dots < grey.width * grey.height // 100:      # how dark the text is in this picture
        dots += counts[ink]
        ink -= 1
    clear = darker.point(lambda v: 0 if v > text * ink else 255).filter(ImageFilter.MinFilter(7))
    blur, mark = ImageFilter.GaussianBlur(3), 0.3 * ink             # half as dark as the code, times four
    seen = ImageChops.multiply(darker, clear).point(lambda v: min(255, 4 * v)).filter(blur)
    level = ImageMath.lambda_eval(lambda a: a["convert"](a["min"](a["seen"] * 255 / a["max"](a["clear"], 20), 255), "L"),
                                  seen=seen.convert("I"), clear=clear.filter(blur).convert("I"))
    return level.point(lambda v: 255 - min(255, max(0, int((v - 0.7 * mark) * 255 / (0.6 * mark)))))


def _letters(picture, seconds: float) -> str:
    file = io.BytesIO()
    picture.save(file, "PNG", compress_level=1)
    try:
        p = subprocess.run([ocr.program(), "stdin", "stdout", "-l", "eng", "--psm", "11", "-c", f"tessedit_char_whitelist={LETTERS}-"], input=file.getvalue(), capture_output=True,
                           timeout=seconds, env=os.environ | {"OMP_THREAD_LIMIT": "1"}, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return ""
    return p.stdout.decode("utf-8", "replace")


def read(picture: bytes, codes: Issued, seconds: float = SECONDS) -> set[int]:
    """The log entries whose code lies faintly across a photo or screenshot. Nothing when it cannot be read."""
    try:
        from PIL import Image, ImageOps
    except ImportError:
        return set()
    if not codes or not ocr.program():
        return set()
    from .viewer import SLOPE
    end = time.monotonic() + seconds
    try:
        w, h = ocr._size(picture)
        if not 0 < w * h <= ocr.PIXELS:
            return set()
        grey = ImageOps.exif_transpose(Image.open(io.BytesIO(picture), formats=("PNG", "JPEG"))).convert("L")
        text = _letters(grey, seconds) + "\n"                       # the line below the page
        for longest, ink, turned in TRIES:
            if hits := find(text, codes):
                return hits
            if (left := end - time.monotonic()) <= 0:
                return set()
            f = longest / max(grey.size)
            ready = _faint(grey.resize((max(1, round(grey.width * f)), max(1, round(grey.height * f))), Image.Resampling.LANCZOS), ink)
            text += _letters(ready.rotate(turned - SLOPE, resample=Image.Resampling.BICUBIC, expand=True, fillcolor=255), left) + "\n"
        return find(text, codes)
    except (OSError, ValueError, Image.DecompressionBombError):
        pass
    return set()
