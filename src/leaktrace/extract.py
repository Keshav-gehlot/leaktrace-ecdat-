"""Visible text of the files people share, so that a copy can be recognised in any of them.

Reads PDF, Word (.docx, .doc), PowerPoint (.pptx, .ppt), Excel (.xlsx, .xls), Access (.accdb,
.mdb), OpenDocument (.odt, .ods, .odp), RTF, HTML and plain text (CSV, JSON, Markdown and so on).
The type comes from the file's content, never its name: a copy may have been renamed.

Tables are read row by row, a tab after each cell, with plain numbers and dates as 2026-12-22, so a
workbook, the same rows in Access and a CSV export give nearly the same text. leakwatch.py uses the
tabs to recognise rows whose columns were moved or removed. A PDF has no cells: there a wide gap in
a line counts as one. Old PowerPoint files (.ppt) give each cell as a line of its own.

Not read, and reported as `Unreadable`: password-protected files, .xlsb and archives. `inside` opens
the mails and zip archives that somebody hands in, so each file in them is read. Pictures and
scanned PDFs are read only with `ocr=True` and Tesseract installed (ocr.py); a scanned PDF gives no
text otherwise.

The input may be hostile. XML is split into tags in one pass, so no entity is expanded and the time
grows with the size of the file; what a zip may unpack to and the text returned are both capped; any
failure in a parser becomes `Unreadable`. Nothing is written to disk.
"""

from __future__ import annotations

import codecs
import functools
import html
import io
import itertools
import logging
import re
import struct
import sys
import time
import zipfile
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta

from . import ocr as pictures

LIMIT = 2 * 1024 * 1024    # characters of text returned, about 700 pages
UNPACKED = 64 * 1024 * 1024   # bytes read out of one zip
TYPES = {".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".eml", ".html", ".htm", ".rtf", ".pdf",
         ".docx", ".docm", ".dotx", ".doc", ".dot", ".pptx", ".pptm", ".ppsx", ".ppt", ".pps",
         ".xlsx", ".xlsm", ".xls", ".odt", ".ods", ".odp", ".accdb", ".mdb"}   # names worth opening


class Unreadable(ValueError):
    """The text of this file cannot be read; the message says why."""


def text_of(data: bytes, limit: int = LIMIT, ocr: bool = False) -> str:
    try:
        if pictures.is_picture(data):
            if not ocr:
                raise Unreadable("a picture")
            return pictures.read(data)[:limit]
        reader = _reader(data)
        text = _join(reader(data, limit), limit)
        if ocr and reader is _pdf and not text.strip() and pictures.program():
            text = pictures.read_pdf(data)[:limit]
        return text
    except Unreadable:
        raise
    except pictures.NotRead as e:
        raise Unreadable(str(e)) from e
    except ImportError as e:
        raise Unreadable(f'the Python package {e.name} is missing: run pip install -e "."') from e
    except Exception as e:   # parsers for hostile input: whatever they raise, the file was not read
        raise Unreadable(f"damaged or unsupported file ({type(e).__name__})") from e


FILES = 100                   # opened out of one mail or archive


def inside(data: bytes, depth: int = 3) -> list[bytes | Unreadable]:
    """What a mail (.eml, .msg) or zip archive carries, mails and archives within it included; [data] for
    any other file. A part that cannot be opened stands as the reason. Only for a file that somebody
    handed in: neither the device app nor the public scan opens mails or archives."""
    left = UNPACKED

    def one(data: bytes, depth: int) -> Iterator[bytes | Unreadable]:
        nonlocal left
        opener = _opener(data)
        if opener is None:
            yield data
            return
        if depth == 0:
            yield Unreadable("too many mails or archives inside each other")
            return
        try:
            for part in opener(data, lambda: left):
                if isinstance(part, bytes):
                    left -= len(part)
                    if left < 0:
                        yield Unreadable("too large once unpacked")
                        return
                    yield from one(part, depth - 1)
                else:
                    yield part
        except Exception as e:   # hostile input again: what came before still counts
            yield Unreadable(f"damaged mail or archive ({type(e).__name__})")

    out = list(itertools.islice(one(data, depth), FILES + 1))
    return out if len(out) <= FILES else [*out[:FILES], Unreadable(f"more than {FILES} files inside")]


def _opener(data: bytes):
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = set(z.namelist())
        except Exception:  # noqa: BLE001 (text_of says what is wrong with it)
            return None
        return None if names & {"[Content_Types].xml", "content.xml", "mimetype"} else _members
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return _msg if "__properties_version1.0".encode("utf-16-le") in data else None
    head = data[:65536].replace(b"\r\n", b"\n").partition(b"\n\n")[0]
    fields = {m.lower() for m in re.findall(rb"^([A-Za-z][A-Za-z0-9-]*):", head, re.M)}
    if re.match(rb"[A-Za-z][A-Za-z0-9-]*:", head) and b"from" in fields and fields & {b"mime-version", b"message-id", b"received"}:
        return _mail
    return None


def _members(data: bytes, left) -> Iterator[bytes | Unreadable]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for i in z.infolist():
            if i.flag_bits & 1:
                yield Unreadable("password-protected")
            elif not i.is_dir():
                try:
                    with z.open(i) as f:
                        part = f.read(left() + 1)
                except Exception as e:  # noqa: BLE001 (hostile input: this file is lost, the ones after it are not)
                    part = Unreadable(f"damaged file in an archive ({type(e).__name__})")
                yield part


def _mail(data: bytes, left) -> Iterator[bytes]:
    import email
    for part in email.message_from_bytes(data).walk():
        body = None if part.is_multipart() else part.get_payload(decode=True)
        if body and part.get_content_maintype() == "text" and not part.get_filename():
            try:
                body = body.decode(part.get_content_charset("utf-8"), "replace").encode()
            except LookupError:                  # a character set that does not exist
                pass
        if body:
            yield body


def _msg(data: bytes, left) -> Iterator[bytes]:
    import olefile
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        paths = ole.listdir()
        for path in paths:
            if path[-1] == "__substg1.0_37010102" and path[-2:-1] and path[-2].startswith("__attach"):
                yield ole.openstream(path).read(left() + 1)
            elif path[-1] == "__substg1.0_1000001F":
                yield ole.openstream(path).read(left() + 1).decode("utf-16-le", "replace").encode()
            elif path[-1] == "__substg1.0_1000001E" or (       # the HTML body only where there is no plain one
                    path[-1] == "__substg1.0_10130102" and not any(p[:-1] == path[:-1] and p[-1][:16] == "__substg1.0_1000" for p in paths)):
                yield ole.openstream(path).read(left() + 1)


def is_plain(data: bytes) -> bool:
    """True for text that has no format of its own, so characters can be added to it safely."""
    try:
        return _reader(data) is _text
    except Unreadable:
        return False


def _reader(data: bytes):
    head = data[:1024]
    if data[:4] == b"PK\x03\x04":
        return _zip
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return _ole
    if data[4:19] in (b"Standard Jet DB", b"Standard ACE DB"):
        return _access
    if b"%PDF-" in head:
        return _pdf
    if head.lstrip()[:5] == b"{\\rtf":
        return _rtf
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return lambda d, n: [d.decode("utf-16", "ignore")]
    if b"\0" in data[:8192]:
        raise Unreadable("no reader for this file type")
    if re.search(rb"<!doctype html|<html[\s>]", head, re.I):
        return _html
    return _text


def _join(parts: Iterable[str], limit: int) -> str:
    out, size = [], 0
    for p in parts:
        out.append(p if p.endswith("\t") else p + "\n")      # a cell is followed by the rest of its row
        size += len(out[-1])
        if size >= limit:
            break
    return "".join(out)[:limit].replace("\t\n", "\n").rstrip("\t\n")


def _cell(text) -> str:
    return " ".join(str(text).split()) + "\t"


def _plain(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        if e.start >= len(data) - 3:             # cut off in the middle of a character
            return data[:e.start].decode("utf-8-sig")
        return data.decode("cp1252", "ignore")   # what Excel and Notepad on Windows write by default


def _text(data: bytes, limit: int) -> Iterator[str]:
    yield _plain(data)


_TAG = re.compile(r"<([^<>]*)>|([^<]+)")


def _tags(xml: str) -> Iterator[tuple[str, str]]:
    """("name", attributes), ("/name", "") and ("", text), without namespace prefixes; <x/> gives both tags."""
    for m in _TAG.finditer(xml):
        if m[2] is not None:
            yield "", m[2]
            continue
        name, rest = (*m[1].rstrip("/").split(None, 1), "", "")[:2]
        if name[:1] == "/":
            yield "/" + name[1:].rpartition(":")[2], ""
        else:
            name = name.rpartition(":")[2]
            yield name, rest
            if m[1].endswith("/"):
                yield "/" + name, ""


def tags(page: str) -> Iterator[tuple[str, str]]:
    """The tags and texts of an HTML page, without its comments."""
    first, *others = page.split("<!--")
    return _tags(first + "".join(x.partition("-->")[2] for x in others))


def _html(data: bytes, limit: int) -> Iterator[str]:
    hidden, cell = False, None
    for name, text in tags(_plain(data)):
        name = name.lower()
        if name in ("script", "style"):
            hidden = True
        elif name in ("/script", "/style"):
            hidden = False
        elif name in ("td", "th", "/td", "/th", "tr", "/tr", "/table"):      # </td> and </tr> may be left out
            if cell is not None:
                yield _cell("".join(cell))
            cell = [] if name in ("td", "th") else None
            if name in ("tr", "/tr", "/table"):
                yield ""
        elif not name and not hidden:
            if cell is None:
                yield html.unescape(text)
            else:
                cell.append(html.unescape(text) + " ")
    if cell:
        yield "".join(cell)


def _number(v: str | float) -> str:
    """1234.0 -> 1234, and at most 15 digits, as Excel shows and exports them."""
    try:
        return f"{float(v):.15g}"
    except ValueError:
        return _day(v)


def _day(v) -> str:
    return str(v).replace("T00:00:00", "").removesuffix(" 00:00:00")


def _date(serial: str | float) -> str:
    """An Excel date (days since 30 December 1899) as 2026-12-22, with the time if it has one."""
    try:
        days = float(serial)
        when = str(datetime(1899, 12, 30) + timedelta(seconds=round(days * 86400)))
    except (ValueError, OverflowError):
        return _number(serial)
    return when[11:] if 0 < days < 1 else _day(when)


# --- zip containers: Office since 2007, OpenDocument ---

def _runs(xml: str, end: str = "/p") -> Iterator[str]:
    """The text in <t> elements, in one piece for each `end` tag; table cells and rows as in a sheet."""
    out, inside, ruby, cells = [], False, False, 0
    for name, value in _tags(xml):
        if not name:
            if inside and not ruby:
                out.append(html.unescape(value))
        elif name in ("t", "/t"):
            inside = name == "t"
        elif name in ("rPh", "/rPh"):            # how to pronounce the text beside it
            ruby = name == "rPh"
        elif name == "tc":
            cells += 1
        elif name == "/tc":
            yield _cell("".join(out))
            out, cells = [], max(0, cells - 1)
        elif name == "/tr":
            yield ""
        elif name == end and not cells:
            yield "".join(out)
            out = []
        elif name in ("tab", "br", "cr", "/p"):
            out.append(" ")
    if out:
        yield "".join(out)


def _date_styles(xml: str) -> set[int]:
    """Numbers of the cell styles that show a date or a time; Excel marks a date in no other way."""
    dates, styles, inside = {*range(14, 23), *range(27, 37), *range(45, 48), *range(50, 59)}, [], False
    for name, value in _tags(xml):
        number = re.search(r'\bnumFmtId="(\d+)"', value)
        if name == "numFmt" and number and (code := re.search(r'\bformatCode="([^"]*)"', value)):
            if re.search("[dmyhs]", re.sub(r'"[^"]*"|\[[^\]]*\]|\\.', "", html.unescape(code[1])), re.I):
                dates.add(int(number[1]))
        elif name in ("cellXfs", "/cellXfs"):
            inside = name == "cellXfs"
        elif name == "xf" and inside:
            styles.append(int(number[1]) if number else 0)
    return {i for i, n in enumerate(styles) if n in dates}


def _sheet(xml: str, strings: list[str], dates: set[int], first_day: int) -> Iterator[str]:
    kind, inside, cell, is_date = "n", False, "", False
    for name, value in _tags(xml):
        if not name:
            if inside:
                cell += value
        elif name == "c":
            found = re.search(r"""\bt=["'](\w+)""", value)
            style = re.search(r"""\bs=["'](\d+)""", value)
            kind, cell, is_date = found[1] if found else "n", "", bool(style) and int(style[1]) in dates
        elif name in ("v", "t", "/v", "/t"):
            inside = name in ("v", "t")
        elif name == "/c" and cell:
            if kind == "s":
                yield _cell(strings[int(cell)] if int(cell) < len(strings) else "")
            elif kind == "n":
                yield _cell(_date(float(cell) + first_day) if is_date else _number(cell))
            else:
                yield _cell(html.unescape(cell))
        elif name == "/row":
            yield ""


def _open_document(xml: str) -> Iterator[str]:
    out, body, skip, cells = [], False, False, 0
    for name, value in _tags(xml):
        if name == "body":
            body = True
        elif not body:
            continue
        elif not name:
            if not skip:
                out.append(html.unescape(value))
        elif name == "table-cell":
            cells += 1
            if found := re.search(r'\boffice:(?:date-)?value="([^"]*)"', value):
                skip = True                      # the number or date itself, not the way it is shown
                out.append(_number(found[1]))
        elif name == "/table-cell":
            yield _cell("".join(out))
            out, skip, cells = [], False, max(0, cells - 1)
        elif name == "/table-row":
            yield ""
        elif name in ("/p", "/h") and not cells:
            yield "".join(out)
            out = []
        elif name in ("tab", "s", "line-break", "/p", "/h"):
            out.append(" ")


def _zip(data: bytes, limit: int) -> Iterator[str]:
    left = UNPACKED
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()

        def parts(pattern: str) -> list[str]:
            found = [n for n in names if re.fullmatch(pattern, n, re.I)]
            return sorted(found, key=lambda n: [int(x) for x in re.findall(r"\d+", n)])

        def xml(name: str) -> str:
            nonlocal left
            with z.open(name) as f:
                raw = f.read(left)
            left -= len(raw)
            return raw.decode("utf-8", "ignore")

        if texts := parts(r"word/document\d*\.xml"):        # Word on the web writes document2.xml
            for n in texts + parts(r"word/(footnotes|endnotes|diagrams/data)\d*\.xml"):
                yield from _runs(xml(n))
        elif slides := parts(r"ppt/slides/slide\d+\.xml"):
            for n in slides + parts(r"ppt/(notesSlides/notesSlide|diagrams/data)\d+\.xml"):
                yield from _runs(xml(n))
        elif sheets := parts(r"xl/worksheets/sheet\d*\.xml"):
            strings = [s for n in parts(r"xl/sharedStrings\.xml") for s in _runs(xml(n), "/si")]
            dates = {i for n in parts(r"xl/styles\.xml") for i in _date_styles(xml(n))}
            since_1904 = any(re.search(r'\bdate1904="(1|true)"', xml(n)) for n in parts(r"xl/workbook\.xml"))
            for n in sheets:
                yield from _sheet(xml(n), strings, dates, 1462 if since_1904 else 0)
            for n in parts(r"xl/drawings/drawing\d+\.xml"):
                yield from _runs(xml(n))
        elif "content.xml" in names:
            if "META-INF/manifest.xml" in names and "encryption-data" in xml("META-INF/manifest.xml"):
                raise Unreadable("password-protected")
            yield from _open_document(xml("content.xml"))
        else:
            raise Unreadable("no reader for this file type")


# --- Office 97-2003 ---

def _ole(data: bytes, limit: int) -> Iterator[str]:
    import olefile
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        has = ole.exists
        if has("EncryptedPackage"):
            raise Unreadable("password-protected")
        if has("WordDocument"):
            yield _doc(ole, limit)
        elif has("Workbook") or has("Book"):
            yield from _xls(data)
        elif has("PowerPoint Document"):
            if has("PP97_DUALSTORAGE/PowerPoint Document"):   # saved for PowerPoint 95 and 97 at once
                yield from _ppt(ole.openstream("PP97_DUALSTORAGE/PowerPoint Document").read())
                return
            if has("Text_Content"):
                raise Unreadable("saved by PowerPoint 95 or older")
            if has("EncryptedSummary") or (has("Current User") and ole.openstream("Current User").read(16)[12:16] == b"\xdf\xc4\xd1\xf3"):
                raise Unreadable("password-protected")
            yield from _ppt(ole.openstream("PowerPoint Document").read())
        else:
            raise Unreadable("no reader for this file type")


def _doc(ole, limit: int) -> str:
    """Text of a Word 97-2003 file through its piece table ([MS-DOC] 2.4.1), or of a plain Word 6/95 one."""
    main = ole.openstream("WordDocument").read()
    version, flags = struct.unpack_from("<H", main, 2)[0], struct.unpack_from("<H", main, 10)[0]
    if flags & 0x0100:
        raise Unreadable("password-protected")
    if version < 193:
        start, end = struct.unpack_from("<II", main, 0x18)
        text = main[start:end].decode("cp1252", "ignore")
    else:
        table = ole.openstream("1Table" if flags & 0x0200 else "0Table").read()
        at, size = struct.unpack_from("<II", main, 0x01A2)
        clx, i = table[at:at + size], 0
        while clx[i] == 1:                          # formatting blocks before the piece table
            i += 3 + struct.unpack_from("<H", clx, i + 1)[0]
        n = (struct.unpack_from("<I", clx, i + 1)[0] - 4) // 12
        ends, pieces, out, size = struct.unpack_from(f"<{n + 1}I", clx, i + 5), i + 5 + 4 * (n + 1), [], 0
        for k in range(n):
            fc, count = struct.unpack_from("<I", clx, pieces + 8 * k + 2)[0], ends[k + 1] - ends[k]
            if fc & 0x40000000:
                start = (fc & 0x3FFFFFFF) // 2
                out.append(main[start:start + count].decode("cp1252", "replace"))
            else:
                out.append(main[fc:fc + 2 * count].decode("utf-16-le", "replace"))
            size += len(out[-1])
            if size >= limit:
                break
        text = "".join(out)
    text = re.sub("\x13[^\x13\x14\x15]*\x14?", "", text)      # field codes; their results stay
    text = text.replace("\x07\x07", "\n").replace("\x07", "\t").replace("\r", "\n")   # end of a row, a cell, a paragraph
    return re.sub("[\x00-\x08\x0b-\x1f]", " ", text)


def _ppt(stream: bytes) -> Iterator[str]:
    """Text atoms of a PowerPoint 97-2003 file ([MS-PPT] 2.9), without the slide masters."""
    todo = [(0, len(stream))]
    while todo:
        i, end = todo.pop()
        if i + 8 > end:
            continue
        version, kind, size = struct.unpack_from("<HHI", stream, i)
        body, stop = i + 8, min(i + 8 + size, end)
        todo.append((stop, end))
        if version & 0xF == 0xF:
            if kind != 0x03F8:
                todo.append((body, stop))
        elif kind == 0x0FA0:
            yield stream[body:stop].decode("utf-16-le", "ignore")
        elif kind == 0x0FA8:
            yield stream[body:stop].decode("latin-1")


def _xls(data: bytes) -> Iterator[str]:
    import xlrd
    try:
        book = xlrd.open_workbook(file_contents=data, logfile=io.StringIO(), on_demand=True, ragged_rows=True)
    except xlrd.XLRDError as e:
        raise Unreadable("password-protected" if "encrypted" in str(e).lower() else f"damaged workbook ({e})") from e
    shown = {xlrd.XL_CELL_NUMBER: _number, xlrd.XL_CELL_DATE: lambda v: _date(v + 1462 * book.datemode)}
    for sheet in book.sheets():
        for row in range(sheet.nrows):
            yield from (_cell(shown.get(c.ctype, str)(c.value)) for c in sheet.row(row) if c.ctype != xlrd.XL_CELL_ERROR)
            yield ""


# --- the rest ---

@functools.lru_cache(maxsize=1)
def _access_library():
    """access-parser with two changes: it reads bytes, so no copy of the file goes to disk, and a
    value it cannot convert is left out instead of losing its whole table."""
    from access_parser import access_parser as library
    logging.getLogger("access_parser").setLevel(logging.CRITICAL)
    convert = library.parse_type

    def value(*args, **kwargs):
        try:
            return convert(*args, **kwargs)
        except (ValueError, OverflowError):
            return None
    library.read_db_file, library.parse_type = (lambda content: content), value
    return library


def _access(data: bytes, limit: int) -> Iterator[str]:
    # Access 2010 and later: same pages as 2007, but the library takes an unknown version for Access 97
    data = data[:20] + bytes([min(data[20], 3), 0, 0, 0]) + data[24:]
    db = _access_library().AccessParser(data)
    for name in db.catalog:
        if name.startswith(("MSys", "~", "f_")):
            continue
        if not (table := db.get_table(name)):
            continue
        rows = table.parse()
        columns = [rows.get(c.col_name_str, ()) for _, c in sorted(table.columns.items())]
        for row in itertools.zip_longest(*columns):
            yield from (_cell(_number(v) if isinstance(v, float) else _day(v)) for v in row
                        if v is not None and not isinstance(v, bytes))
            yield ""


def _pdf(data: bytes, limit: int) -> Iterator[str]:
    import pypdf
    logging.getLogger("pypdf").setLevel(logging.CRITICAL)
    pdf = pypdf.PdfReader(io.BytesIO(data))
    if pdf.is_encrypted and not pdf.decrypt(""):
        raise Unreadable("password-protected")
    for p in pdf.pages:
        yield _with_columns(p, p.extract_text())


def _with_columns(page, text: str) -> str:
    """The same lines, with a tab where the page leaves a gap of two or more spaces."""
    try:
        shown = page.extract_text(extraction_mode="layout")
    except Exception:  # noqa: BLE001 (this only adds the columns; the text itself is already read)
        return text
    rows = {"".join(s.split()): s.strip() for s in shown.splitlines() if "  " in s.strip()}
    return "\n".join(re.sub(" {2,}", "\t", rows.get("".join(s.split()), s)) for s in text.splitlines())


_RTF = re.compile(r"\\([a-z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-f]{2})|\\([^a-z])|([{}])|[\r\n]+|([^\\{}\r\n]+)", re.I)
_RTF_SKIP = {"fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "themedata", "listtable", "generator"}


def _rtf(data: bytes, limit: int) -> Iterator[str]:
    skip, stack, out, fallback, drop, table = False, [], [], 1, 0, False
    file, at, page, raw = data.decode("latin-1"), 0, "cp1252", bytearray()      # raw: characters in the file's code page; some take two bytes
    while m := _RTF.search(file, at):
        at = m.end()
        word, number, hexed, symbol, brace, text = m.groups()
        if raw and (word or symbol or brace):
            out.append(raw.decode(page, "ignore"))
            raw.clear()
        if word == "bin":                           # so many bytes that are no text, braces among them
            at += max(0, int(number or 0))
        elif brace == "{":
            stack.append((skip, fallback))
        elif brace == "}":
            skip, fallback = stack.pop() if stack else (False, 1)
        elif symbol == "*" or word in _RTF_SKIP:
            skip = True
        elif skip:
            pass
        elif word == "ansicpg":
            try:
                page = codecs.lookup(f"cp{int(number or 1252)}").name
            except LookupError:
                pass
        elif word == "uc":
            fallback = int(number or 1)
        elif word == "u" and number:
            out.append(chr(int(number) % 65536))
            drop = fallback                         # the characters after \u repeat it for old readers
        elif word in ("intbl", "pard"):
            table = word == "intbl"
        elif word in ("cell", "row") or (word == "par" and not table):
            out.append("\t" if word == "cell" else "\n")
        elif word in ("par", "line", "tab", "page", "sect"):
            out.append(" ")
        elif hexed:
            if drop:
                drop -= 1
            else:
                raw += bytes.fromhex(hexed)
        elif symbol in ("\\", "{", "}"):
            out.append(symbol)
        elif text:
            raw += text[drop:].encode("latin-1")
            drop = max(0, drop - len(text))
    out.append(raw.decode(page, "ignore"))
    yield "".join(out).encode("utf-16", "surrogatepass").decode("utf-16", "ignore")


def main(argv: list[str] | None = None) -> None:
    """`leaktrace read`: a file on standard input, its texts as JSON on standard output. The public web watch
    runs it as a process of its own, because files from strangers can hang a reader or ask for all memory.
    With --codes the first line holds the codes of look-only pages (screencode.py), and pictures are searched for them."""
    import hashlib
    import json
    import os
    import threading

    codes = None
    if (sys.argv[1:] if argv is None else argv) == ["--codes"]:
        from . import screencode
        codes = screencode.Issued(json.loads(sys.stdin.buffer.readline()))
    end = threading.Timer(120 if codes else 60, os._exit, (3,))
    end.daemon = True
    end.start()
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (3 * 1024 ** 3,) * 2)
    except (ImportError, ValueError, OSError):       # Windows has no such limit, macOS does not keep to it
        pass
    texts, why, views, parts, start = [], [], [], inside(sys.stdin.buffer.read()), time.monotonic()
    for part in parts:
        text = ""
        try:
            if isinstance(part, Unreadable):
                raise part
            text = text_of(part, ocr=True)
            texts.append((text, hashlib.sha384(part).hexdigest()))
        except Unreadable as e:
            why.append(str(e))
        if codes and isinstance(part, bytes):
            from . import ocr
            seen = screencode.find(text, codes) or (screencode.read(part, codes, start + 80 - time.monotonic()) if ocr.is_picture(part) and time.monotonic() < start + 75 else ())
            if seen:
                views.append((hashlib.sha384(part).hexdigest(), sorted(seen)))
    note = ", ".join(dict.fromkeys(why))
    if why and len(parts) > 1:
        note = f"{len(why)} of the {len(parts)} parts of this file were not read ({note})"
    json.dump({"parts": texts, "why": note, "views": views}, sys.stdout)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
