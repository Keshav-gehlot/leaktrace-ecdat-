"""Text in photos, screenshots and scanned PDFs, read with Tesseract when it is installed.

Used where somebody hands a file to the server or the public scan fetches one. The apps on
people's laptops and phones never use it: the privacy notice says their photos are not read.

Tesseract is a separate program (Apache-2.0) and not packed with LeakTrace: on Windows its
installer, on Linux `apt install tesseract-ocr`, on macOS `brew install tesseract`. It is looked up
on the PATH and in its usual Windows folder. LEAKTRACE_OCR_LANG names other languages, for example
eng+hin, when their data is installed.

The input may be hostile, so Tesseract runs as its own process with a time limit and one thread,
and a picture says its size before it is opened. Recognition makes mistakes, more in a poor photo:
what comes out is good enough to compare with registered documents, not to quote from.
"""

from __future__ import annotations

import io
import os
import shutil
import struct
import subprocess
import sys
import time
from collections.abc import Iterator

PIXELS = 60_000_000        # a 50-megapixel phone photo passes
PAGES, SECONDS = 20, 120   # of one scanned PDF
_WINDOWS = r"C:\Program Files\Tesseract-OCR\tesseract.exe"


class NotRead(ValueError):
    """Why there is no text; extract.py turns it into Unreadable."""


def program() -> str | None:
    return shutil.which("tesseract") or (_WINDOWS if sys.platform == "win32" and os.path.exists(_WINDOWS) else None)


def is_picture(data: bytes) -> bool:
    return data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff"


def _size(data: bytes) -> tuple[int, int]:
    """Width and height from the header, without decoding the picture."""
    if data[:4] == b"\x89PNG":
        return struct.unpack(">II", data[16:24])
    i = 2
    while i + 9 <= len(data) and data[i] == 0xFF:
        mark, length = data[i + 1], struct.unpack(">H", data[i + 2:i + 4])[0]
        if 0xC0 <= mark <= 0xCF and mark not in (0xC4, 0xC8, 0xCC):
            h, w = struct.unpack(">HH", data[i + 5:i + 9])
            return w, h
        i += 2 + length
    raise NotRead("damaged picture")


def read(picture: bytes, size: tuple[int, int] | None = None, seconds: float = 60) -> str:
    exe = program()
    if exe is None:
        raise NotRead("text in a picture is read only where Tesseract is installed")
    w, h = size or _size(picture)
    if not 0 < w * h <= PIXELS:
        raise NotRead("picture too large")
    lang = os.environ.get("LEAKTRACE_OCR_LANG", "eng")
    for mode in ("1", "3"):         # 1 also turns a photo taken sideways; it needs data some installations lack
        try:
            p = subprocess.run([exe, "stdin", "stdout", "-l", lang, "--psm", mode, "tsv"], input=picture, capture_output=True,
                               timeout=seconds, env=os.environ | {"OMP_THREAD_LIMIT": "1"},
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            raise NotRead("reading this picture took too long") from None
        if p.returncode == 0:
            return _text(p.stdout.decode("utf-8", "replace"))
    raise NotRead("Tesseract could not read this picture")


def _text(tsv: str) -> str:
    """Tesseract's words as text. It reads a table column by column, so when most rows on the page have
    three cells or more, the rows are put together again from where the words stand, a tab between cells."""
    lines: dict[tuple, list[tuple]] = {}
    for row in tsv.splitlines()[1:]:
        c = row.split("\t")
        if len(c) == 12 and c[0] == "5" and c[11].strip():
            x, y, w, h = map(int, c[6:10])
            lines.setdefault(tuple(c[1:5]), []).append((x, y, w, h, c[11]))
    plain = "\n".join(" ".join(w[4] for w in line) for line in lines.values())
    rows = _rows(list(lines.values()))
    if sum(r.count("\t") >= 2 for r in rows) * 2 > len(rows):
        return "\n".join(rows)
    return plain


def _rows(lines: list[list[tuple]]) -> list[str]:
    dx = sum(a[-1][0] - a[0][0] for a in lines)
    dy = sum(a[-1][1] - a[0][1] for a in lines)
    turned = abs(dy) > abs(dx)                      # a photo taken sideways: the boxes are not turned back
    sign = 1 if (dy if turned else dx) >= 0 else -1
    words = []                                      # (start, end, middle across, height, text) along the reading direction
    for x, y, w, h, text in (word for line in lines for word in line):
        along, size, across, high = (y, h, -(x + w / 2), w) if turned else (x, w, y + h / 2, h)
        words.append((along if sign > 0 else -along - size, along + size if sign > 0 else -along, sign * across, high, text))
    if not words:
        return []
    high = sorted(w[3] for w in words)[len(words) // 2]
    rows: list[list[tuple]] = []
    for w in sorted(words):                         # left to right, each word joins the row whose end it continues
        row = min(rows, key=lambda r: abs(r[-1][2] - w[2]), default=None)
        if row is None or abs(row[-1][2] - w[2]) > 0.6 * high:
            rows.append([w])
        else:
            row.append(w)
    rows.sort(key=lambda r: r[0][2])
    return ["".join(("" if i == 0 else "\t" if w[0] - r[i - 1][1] > high else " ") + w[4] for i, w in enumerate(r)) for r in rows]


def _pages(data: bytes) -> Iterator[tuple[bytes, tuple[int, int]]]:
    """The pictures a scanned PDF consists of, in a form Tesseract takes."""
    import pypdf
    for page in pypdf.PdfReader(io.BytesIO(data)).pages[:PAGES]:
        for ref in (page.get("/Resources", {}).get_object().get("/XObject") or {}).values():
            x = ref.get_object()
            if x.get("/Subtype") != "/Image":
                continue
            w, h = int(x["/Width"]), int(x["/Height"])
            if not 200 * 200 <= w * h <= PIXELS:        # logos and lines hold no text
                continue
            try:
                raw = x.get_data()
            except Exception:  # noqa: BLE001 (pypdf raises many kinds; a damaged picture must not hide the other pages)
                continue
            if raw[:3] == b"\xff\xd8\xff" or raw[:2] in (b"II", b"MM"):     # JPEG, or fax pages as pypdf wraps them
                yield raw, (w, h)
            elif len(raw) == w * h * 3:
                yield b"P6 %d %d 255\n" % (w, h) + raw, (w, h)
            elif len(raw) == w * h:
                yield b"P5 %d %d 255\n" % (w, h) + raw, (w, h)
            elif len(raw) == (w + 7) // 8 * h:
                yield b"P4 %d %d\n" % (w, h) + bytes(b ^ 255 for b in raw), (w, h)


def read_pdf(data: bytes) -> str:
    end, out, why = time.monotonic() + SECONDS, [], "no text and no scanned page that can be read"
    for picture, size in _pages(data):
        left = end - time.monotonic()
        if left <= 0:
            break
        try:
            out.append(read(picture, size, left))
        except NotRead as e:            # one page that cannot be read must not hide the others
            why = str(e)
    if not out:
        raise NotRead(why)
    return "\n".join(out)
