"""Look only: a document is shown page by page as pictures, and no file is handed out.

    GET /files/<doc>/view?page=<n>&session=<id>   -> {"page", "pages", "png_b64", "shown_as", "log_index", "ends", "note"}

Every picture carries the person's name and number, the time and the code of this view (screencode.py), across the page and
below it. The code leads back from a photo to the log entry. Each page asks for the right to look again, so nothing can be shown after the end of a share. The first
page of a session leaves a signed receipt whose session starts with "view:"; the person has seen the content from
then on, so for the log this is a release like any other.

What this cannot do: a screen can be photographed, and what somebody has read they can tell. The name on the
picture is a deterrent and a hint for an investigation. It is no evidence: a picture can be cut, painted over or made up.

PDF pages are drawn by PDFium. Office files go through LibreOffice when the server's computer has it (`soffice` on
the PATH); without it, and for every other kind, the text is shown without its layout. Needs the packages of the
extra "view"; without them documents shared this way cannot be shown, and the server says so.
"""

from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
import threading
import time
from functools import lru_cache
from pathlib import Path

from .extract import Unreadable, text_of

WIDTH, HEIGHT, MARGIN, FOOT = 1240, 1754, 100, 84      # A4 at 150 dots per inch, and two lines below it for the person's name and the code
SIZE, LINE = 24, 34
SECONDS = 90                    # for LibreOffice to turn one file into a PDF
PIXELS = 60_000_000             # a 50-megapixel photo passes
LONGEST = 4000                  # dots; a page or picture that is longer is shown smaller
FONT = Path(__file__).with_name("web") / "geist.woff2"
CODE = FONT.with_name("jetbrains-mono.woff2")
SLOPE = 32                      # degrees; screencode.py turns a photo back by as much
_pdfium = threading.Lock()      # PDFium does one thing at a time


class CannotShow(ValueError):
    pass


def ready() -> bool:
    try:
        import PIL.Image  # noqa: F401
        import pypdfium2  # noqa: F401
        return True
    except ImportError:
        return False


def _office() -> str | None:
    return shutil.which("soffice") or shutil.which("libreoffice")


@lru_cache(maxsize=3)           # the documents people are looking at now; each page is a request of its own
def _pdf_from(content: bytes, ending: str) -> bytes | None:
    """The file as a PDF, made by LibreOffice. None: it is not there, or it could not do it."""
    program = _office()
    if not program or ending not in (".doc", ".docx", ".odt", ".rtf", ".ppt", ".pptx", ".odp", ".xls", ".xlsx", ".ods"):
        return None
    with tempfile.TemporaryDirectory(prefix="leaktrace-view-") as d:
        source = Path(d) / ("file" + ending)
        source.write_bytes(content)
        try:
            subprocess.run([program, f"-env:UserInstallation={(Path(d) / 'profile').as_uri()}", "--headless", "--norestore", "--convert-to", "pdf",
                            "--outdir", d, str(source)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=SECONDS)
            return source.with_suffix(".pdf").read_bytes()
        except (OSError, subprocess.TimeoutExpired):
            return None


def _font(size: int, file: Path = FONT, weight: int = 0):
    from PIL import ImageFont
    font = ImageFont.truetype(io.BytesIO(file.read_bytes()), size)
    if weight:
        font.set_variation_by_axes([weight])
    return font


@lru_cache(maxsize=3)
def _lines(text: str) -> list[str]:
    """The text cut into lines that fit the page."""
    font, room, out = _font(SIZE), WIDTH - 2 * MARGIN, []
    for given in text.replace("\t", "    ").splitlines():
        line = ""
        for word in given.split(" "):
            longer = f"{line} {word}" if line else word
            if font.getlength(longer) <= room:
                line = longer
                continue
            if line:
                out.append(line)
            while font.getlength(word) > room:      # one "word" without a space, such as a hash
                n = max(1, int(len(word) * room / font.getlength(word)))
                while n > 1 and font.getlength(word[:n]) > room:
                    n -= 1
                out.append(word[:n])
                word = word[n:]
            line = word
        out.append(line)
    return out or [""]


def _missing(text: str) -> bool:
    """Whether the font lacks a letter of this text; such a letter is drawn as an empty box."""
    font = _font(SIZE)
    box = bytes(font.getmask("\U0010fffd"))
    return any(bytes(font.getmask(c)) == box for c in set(text[:200_000]) if c.isprintable() and not c.isspace())


def _fitted(picture):
    from PIL import Image
    scale = min(WIDTH / picture.width, LONGEST / picture.height)
    return picture.resize((max(1, round(picture.width * scale)), max(1, round(picture.height * scale))), Image.Resampling.LANCZOS)


def draw(content: bytes, filename: str, page: int):
    """One page: (picture, number of pages, "pdf" | "picture" | "text", what the person should know)."""
    from PIL import Image, ImageDraw, ImageOps
    ending, note = Path(filename).suffix.lower(), ""
    pdf = content if content[:1024].lstrip().startswith(b"%PDF-") else _pdf_from(content, ending)
    if pdf:
        import pypdfium2
        with _pdfium:
            try:
                doc = pypdfium2.PdfDocument(pdf)
            except pypdfium2.PdfiumError as e:
                raise CannotShow("this PDF is damaged or needs a password") from e
            try:
                pages = len(doc)
                _within(page, pages)
                w, h = doc[page - 1].get_size()
                picture = doc[page - 1].render(scale=min(WIDTH / max(w, 1), LONGEST / max(h, 1))).to_pil().convert("RGB")
            except pypdfium2.PdfiumError as e:
                raise CannotShow("this page of the PDF is damaged") from e
            finally:
                doc.close()
        return picture, pages, "pdf", note
    if content.startswith((b"\x89PNG", b"\xff\xd8\xff")):
        _within(page, 1)
        try:
            found = Image.open(io.BytesIO(content), formats=("PNG", "JPEG"))
            if found.width * found.height > PIXELS:
                raise CannotShow("this picture is too large to be shown")
            found = _fitted(ImageOps.exif_transpose(found).convert("RGBA"))      # a phone writes down how it was held, and does not turn the picture
            paper = Image.new("RGBA", found.size, "white")              # what is transparent would come out black
            return Image.alpha_composite(paper, found).convert("RGB"), 1, "picture", note
        except (OSError, ValueError, Image.DecompressionBombError) as e:
            raise e if isinstance(e, CannotShow) else CannotShow("this picture is damaged") from e
    try:
        text = text_of(content)
    except Unreadable as e:
        raise CannotShow(f"this file cannot be shown: {e}") from e
    lines, fit = _lines(text), (HEIGHT - 2 * MARGIN) // LINE
    pages = -(-len(lines) // fit)
    _within(page, pages)
    here = lines[(page - 1) * fit:page * fit]
    picture = Image.new("RGB", (WIDTH, HEIGHT), "white")
    ImageDraw.Draw(picture).text((MARGIN, MARGIN), "\n".join(here), fill="#16201f", font=_font(SIZE), spacing=LINE - SIZE)
    note = "" if ending in (".txt", ".csv", ".md", "") else "This is the text of the file, without its layout. "
    if _missing("".join(here)):
        note += "Letters that this server has no font for are shown as empty boxes."
    return picture, pages, "text", note.strip()


def _within(page: int, pages: int) -> None:
    if not 1 <= page <= pages:
        raise CannotShow("there is no such page")


def stamp(picture, across: str, below: str, code: str, width: int = 0) -> bytes:
    """The picture as PNG, with the first text and the code faint across the whole page and the second text in a line below it."""
    from PIL import Image, ImageDraw
    w, h = picture.size
    small, large, wide = _font(20), _font(30), _font(60, CODE, 800)
    side = int((w * w + h * h) ** 0.5) + 200
    sheet = Image.new("L", (side, side), 0)
    pen, after = ImageDraw.Draw(sheet), large.getlength(across) + 80
    step = after + wide.getlength(code) + 80
    for row, y in enumerate(range(0, side, 230)):
        x = -step * (row % 2) / 2
        while x < side:
            pen.text((x, y + 22), across, fill=46, font=large)
            pen.text((x + after, y), code, fill=70, font=wide)
            x += step
    sheet = sheet.rotate(SLOPE, resample=Image.Resampling.BICUBIC)
    left, top = (side - w) // 2, (side - h) // 2
    out = Image.new("RGB", (w, h + FOOT), "#f0f1eb")
    out.paste(picture, (0, 0))
    out.paste(Image.new("RGB", (w, h), "#6b7674"), (0, 0), sheet.crop((left, top, left + w, top + h)))
    pen, mono = ImageDraw.Draw(out), _font(36, CODE, 700)
    pen.line((0, h, w, h), fill="#82918d", width=2)
    pen.text((20, h + 14), below, fill="#101719", font=small, spacing=14)
    pen.text((w - 24 - mono.getlength(code), h + 24), code, fill="#101719", font=mono)
    if 300 <= width < w:
        out = out.resize((width, round(out.height * width / w)), Image.Resampling.LANCZOS)
    file = io.BytesIO()
    out.save(file, "PNG", compress_level=6)
    return file.getvalue()


def labels(name: str, account_id: int, at: float, log_index: int, code: str) -> tuple[str, str, str]:
    """What is written on each page. A name in letters the font lacks is left out; the person's number is always there."""
    who = f"person {account_id}" if _missing(name) else f"{name[:60]} (person {account_id})"
    when = time.strftime("%d %b %Y %H:%M UTC", time.gmtime(at))
    return f"{who}  {when}", f"Shown to {who} on {when}.\nLog entry {log_index}. To look at only.", code
