"""RESEARCH PROTOTYPE: a recipient's mark in a Word file, made of letters moved sideways.

Not reviewed, not measured on real phones or printers, and not used by the server. The delivery it is meant for is the
candidate in ``embedding.py`` (docs/paper/EMBEDDING_PROTOCOL.md, direction 5), which has not been adopted.

Every second inner letter of a word can carry one symbol: the letter stands 0.2 pt (0.07 mm) to the right or to the left
of its place. ``prepare`` cuts such pairs of letters out of the document and gives both versions of each as a block;
the rest, the skeleton, is the same for everybody. The recipient's device puts its own blocks back in (``assemble``), so
the distributor never handles a finished copy. ``read`` finds the symbols in a leaked copy, as a Word file or as a PDF.

What it does not survive: retyping, text recognition, copying the text, "clear formatting", or anybody who looks into the
file and removes the character spacing. One person can do that alone, and then nobody can be named. Where text is
missing or changed the symbols there are None, never guessed.
"""

from __future__ import annotations

import bisect
import difflib
import io
import re
import zipfile
import zlib
from collections import defaultdict
from dataclasses import dataclass
from html import unescape
from typing import Sequence

PART = "word/document.xml"
STEP = 8                    # extra character spacing in twentieths of a point: moves the letter 0.2 pt each way
MAX_XML = 64 << 20
_RUN = re.compile(r"<w:r(?: [^>]*)?>(<w:rPr>(?:(?!</w:rPr>).)*</w:rPr>)?<w:t(?: [^>]*)?>([^<]*)</w:t></w:r>", re.S)
_ANY_RUN = re.compile(r"<w:r(?: [^>]*)?>(.*?)</w:r>|(</w:p>)", re.S)
_TEXT = re.compile(r"<w:t(?: [^>]*)?>([^<]*)</w:t>|<w:(?:tab|br|cr)\b")
_SPACING = re.compile(r'<w:spacing\b[^>]*?w:val="(-?\d+)"[^>]*/>')
_UNIT = re.compile(r"&[^;\s]{1,10};|.", re.S)
_TOKEN = re.compile(r"<\?leaktrace (\d+)\?>")
# scripts whose letters stand alone: cutting a word of joined letters (Arabic, Devanagari) would change how it looks
_LETTER = re.compile(r"[A-Za-z\u00c0-\u024f\u0370-\u03ff\u0400-\u04ff]")
# what comes after w:spacing in the order Word's format demands
_LATER = re.compile(r"<w:(?:w|kern|position|sz|szCs|highlight|u|effect|bdr|shd|fitText|vertAlign|rtl|cs|em|lang|eastAsianLayout|specVanish|oMath)\b")


class MarkError(ValueError):
    pass


@dataclass(frozen=True)
class Skeleton:
    """The document without its marked letters. The same for every recipient."""
    data: bytes                     # a zip like the Word file, with numbered gaps in its text
    positions: int


def _xml(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if z.getinfo(PART).file_size > MAX_XML:
                raise MarkError("the document is too large")
            return z.read(PART).decode("utf-8")
    except (zipfile.BadZipFile, KeyError, UnicodeDecodeError, RuntimeError, OSError, EOFError, zlib.error) as e:
        raise MarkError("this is not a Word file (.docx)") from e


def _with(data: bytes, xml: str) -> bytes:
    """The same file with another main part."""
    out = io.BytesIO()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as old, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as new:
            for i in old.infolist():
                new.writestr(i.filename, xml.encode("utf-8") if i.filename == PART else old.read(i))
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error) as e:
        raise MarkError("the Word file is damaged") from e
    return out.getvalue()


def _run(text: str, look: str, extra: int = 0) -> str:
    """One run in the look of the original, with ``extra`` character spacing."""
    if extra:
        have = _SPACING.search(look)
        if have:
            look = look.replace(have.group(0), f'<w:spacing w:val="{int(have.group(1)) + extra}"/>')
        else:
            inside = look[len("<w:rPr>"):-len("</w:rPr>")] if look else ""
            later = _LATER.search(inside)
            at = later.start() if later else len(inside)
            look = f'<w:rPr>{inside[:at]}<w:spacing w:val="{extra}"/>{inside[at:]}</w:rPr>'
    return f'<w:r>{look}<w:t xml:space="preserve">{text}</w:t></w:r>'


def prepare(docx: bytes, most: int | None = None) -> tuple[Skeleton, list[tuple[bytes, bytes]]]:
    """(skeleton, both versions of every block): version 0 stands to the left, version 1 to the right."""
    xml, versions = _xml(docx), []
    if "<?leaktrace" in xml:
        raise MarkError("the document already has numbered gaps")

    def cut(m: re.Match) -> str:
        look, units = m.group(1) or "", _UNIT.findall(m.group(2))
        out, plain, i, start = [], [], 0, 0             # start: where the current word began
        while i < len(units):
            if not _LETTER.fullmatch(units[i]):
                start = i + 1
            # the letter after this one is moved: it is neither the first nor the last of its word
            elif (i - start) % 2 == 0 and i + 2 < len(units) and all(map(_LETTER.fullmatch, units[i + 1:i + 3])) and (most is None or len(versions) < most):
                if plain:
                    out.append(_run("".join(plain), look))
                    plain = []
                a, b = units[i:i + 2]
                out.append(f"<?leaktrace {len(versions)}?>")
                versions.append(((_run(a, look) + _run(b, look, STEP)).encode(), (_run(a, look, STEP) + _run(b, look)).encode()))
                i += 2
                continue
            plain.append(units[i])
            i += 1
        return "".join(out + ([_run("".join(plain), look)] if plain else [])) if out else m.group(0)
    return Skeleton(_with(docx, _RUN.sub(cut, xml)), len(versions)), versions


def assemble(skeleton: Skeleton, blocks: Sequence[bytes]) -> bytes:
    """Run by the recipient: the Word file with its own blocks."""
    xml = _gaps(skeleton, len(blocks))
    return _with(skeleton.data, _TOKEN.sub(lambda m: blocks[int(m.group(1))].decode("utf-8"), xml))


def _gaps(skeleton: Skeleton, blocks: int) -> str:
    """The skeleton's text part, after checking that its gaps are numbered 0, 1, 2 ... and as many as the blocks."""
    xml = _xml(skeleton.data)
    if not [int(n) for n in _TOKEN.findall(xml)] == list(range(blocks)) == list(range(skeleton.positions)):
        raise MarkError("the blocks do not fit the document")
    return xml


def _letters(xml: str) -> list[tuple[str, int]]:
    """[(character, its extra spacing)] in reading order; a new paragraph, line or tab is one space."""
    out = []
    for m in _ANY_RUN.finditer(xml):
        if m.group(2):
            out.append((" ", 0))
            continue
        s = _SPACING.search(m.group(1))
        for t in _TEXT.finditer(m.group(1)):
            out += [(c, int(s.group(1)) if s else 0) for u in _UNIT.findall(t.group(1)) for c in unescape(u)] if t.group(1) is not None else [(" ", 0)]
    return out


def _pdf_letters(data: bytes) -> list[tuple[str, float]]:
    """The same from a PDF, in twentieths of a point. How wide a letter is without extra space is learnt from the
    other places in the file where the same two letters meet in the same size."""
    import ctypes
    try:
        import pypdfium2 as pdfium
    except ImportError as e:
        raise MarkError("reading a PDF needs the package pypdfium2") from e
    chars = []                                          # (character, x, y, size)
    try:
        for page in pdfium.PdfDocument(data):
            text = page.get_textpage()
            for i in range(text.count_chars()):
                c, x, y = text.get_text_range(i, 1) or " ", ctypes.c_double(), ctypes.c_double()
                pdfium.raw.FPDFText_GetCharOrigin(text.raw, i, x, y)
                chars.append((c, x.value, y.value, round(pdfium.raw.FPDFText_GetFontSize(text.raw, i), 1)))
            chars.append((" ", 0.0, -1.0, 0.0))
    except pdfium.PdfiumError as e:
        raise MarkError("the PDF cannot be read") from e
    gaps, pairs, single = [], defaultdict(list), defaultdict(list)
    for (c, x, y, s), (d, x2, y2, _) in zip(chars, chars[1:] + chars[-1:]):
        gap = x2 - x if abs(y2 - y) < 1 and c.strip() and d.strip() and 0 < x2 - x < 3 * max(s, 1) else None
        gaps.append(gap)
        if gap is not None:
            pairs[c, d, s].append(gap)
            single[c, s].append(gap)
    # at most half of the equal places carry extra space, so the narrow ones show the plain width
    plain = lambda g: sorted(g)[len(g) // 5]
    pairs, single = ({k: plain(g) for k, g in t.items() if len(g) >= n} for t, n in ((pairs, 6), (single, 1)))
    return [(c, 0.0 if g is None else 20 * (g - pairs.get((c, d[0], s), single[c, s]))) for (c, _, _, s), d, g in zip(chars, chars[1:] + chars[-1:], gaps)]


def read(skeleton: Skeleton, versions: Sequence[tuple[bytes, bytes]], copy: bytes) -> list[int | None]:
    """The symbols in a leaked copy (.docx or .pdf): for every position which of its two versions stands there, or None.

    ``versions`` are the blocks the distributor has opened. Two versions that stand on the same side, or do not hold
    the same two letters, say nothing."""
    found = _pdf_letters(copy) if copy[:1024].lstrip().startswith(b"%PDF") else _letters(_xml(copy))
    pairs = [[_letters(v.decode("utf-8", "replace")) for v in two] for two in versions]
    if any(len(v) != 2 for two in pairs for v in two):
        raise MarkError("a version does not hold two letters")
    text, places = [], []                               # the document's text, and where in it each pair begins
    for m in re.finditer(_TOKEN.pattern + r"|<w:t(?: [^>]*)?>([^<]*)</w:t>|(</w:p>|<w:(?:tab|br|cr)\b)", _gaps(skeleton, len(versions))):
        if m.group(1) is not None:
            places.append(len(text))
            text += [c for c, _ in pairs[int(m.group(1))][0]]
        else:
            text += [" "] if m.group(3) else list(unescape(m.group(2)))
    ours, theirs = ([(m.start(), m.group()) for m in re.finditer(r"\S+", "".join(t))] for t in (text, (c for c, _ in found)))
    begins, there = [], []                              # words of ours that the copy still has, and where
    for a, b, n in difflib.SequenceMatcher(None, [w for _, w in ours], [w for _, w in theirs], autojunk=False).get_matching_blocks():
        begins += [(at, len(w)) for at, w in ours[a:a + n]]
        there += [at for at, _ in theirs[b:b + n]]
    out: list[int | None] = []
    for p, (left, right) in zip(places, pairs):
        j = bisect.bisect_right(begins, (p, MAX_XML)) - 1
        symbol = None
        if j >= 0 and p + 1 < sum(begins[j]) and [c for c, _ in left] == [c for c, _ in right]:
            q = there[j] + p - begins[j][0]
            d, sides = found[q][1] - found[q + 1][1], [_side(v[0][1] - v[1][1]) for v in (left, right)]
            if sides[0] != sides[1] and abs(d) > STEP / 2 and _side(d) in sides:
                symbol = sides.index(_side(d))
        out.append(symbol)
    return out


def _side(d: float) -> int:
    return (d > 0) - (d < 0)
