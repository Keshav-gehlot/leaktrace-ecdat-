"""Text in pictures and scanned PDFs. tests/pictures.zip: the first page of the report and of the table in
tests/formats.zip, rendered to PNG. The tests that need Tesseract are skipped where it is not installed."""
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path

import pytest

from leaktrace import ocr
from leaktrace.agent import Agent
from leaktrace.central import Central
from leaktrace.extract import TYPES, Unreadable, text_of
from leaktrace.leakwatch import Index

from test_extract import FILES

with zipfile.ZipFile(Path(__file__).with_name("pictures.zip")) as z:
    PICTURES = {n: z.read(n) for n in z.namelist()}
needs_tesseract = pytest.mark.skipif(ocr.program() is None, reason="Tesseract is not installed")


def index():
    ix = Index()
    ix.register("report", text_of(FILES["report.docx"]))
    ix.register("table", text_of(FILES["table.xlsx"]))
    return ix


def matches(data):
    return [m.doc_id for m in index().match(text_of(data, ocr=True))]


def pixels(png):
    """An 8-bit grey PNG as (width, height, bytes), so a scanned PDF can be built from it without a library."""
    w, h = struct.unpack(">II", png[16:24])
    assert png[24:29] == b"\x08\0\0\0\0"
    i, body = 8, b""
    while i < len(png):
        n, kind = struct.unpack(">I4s", png[i:i + 8])
        body += png[i + 8:i + 8 + n] if kind == b"IDAT" else b""
        i += 12 + n
    raw, out, last = zlib.decompress(body), bytearray(), bytearray(w)
    for y in range(h):
        f, row = raw[y * (w + 1)], bytearray(raw[y * (w + 1) + 1:(y + 1) * (w + 1)])
        for x in range(w):
            a, b, c = row[x - 1] if x else 0, last[x], last[x - 1] if x else 0
            p = a + b - c
            paeth = min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c), 2, c))[2]
            row[x] = (row[x] + (0, a, b, (a + b) // 2, paeth)[f]) & 255
        out += row
        last = row
    return w, h, bytes(out)


def scanned_pdf(w, h, data, bits=8):
    data = zlib.compress(data)
    parts = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
             b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Resources<</XObject<</I 4 0 R>>>>>>",
             b"<</Type/XObject/Subtype/Image/Width %d/Height %d/ColorSpace/DeviceGray/BitsPerComponent %d/Filter/FlateDecode/Length %d>>stream\n"
             % (w, h, bits, len(data)) + data + b"\nendstream"]
    out, at = b"%PDF-1.4\n", []
    for i, p in enumerate(parts, 1):
        at.append(len(out))
        out += b"%d 0 obj\n" % i + p + b"\nendobj\n"
    return (out + b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % a for a in at)
            + b"trailer<</Size 5/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % len(out))


@needs_tesseract
@pytest.mark.parametrize("name", ["page", "table"])
def test_a_screenshot_is_matched_to_its_document(name):
    assert matches(PICTURES[name + ".png"]) == [{"page": "report"}.get(name, name)]


@needs_tesseract
def test_a_scanned_pdf_is_matched_in_grey_and_black_and_white():
    w, h, grey = pixels(PICTURES["page.png"])
    assert text_of(scanned_pdf(w, h, grey)).strip() == ""                       # without OCR there is no text in it
    assert matches(scanned_pdf(w, h, grey)) == ["report"]
    rows = [grey[y * w:(y + 1) * w] for y in range(h)]
    bw = b"".join(int("".join("1" if p > 140 else "0" for p in r).ljust((w + 7) // 8 * 8, "0"), 2).to_bytes((w + 7) // 8, "big") for r in rows)
    assert matches(scanned_pdf(w, h, bw, bits=1)) == ["report"]


@needs_tesseract
def test_the_server_recognises_a_reported_photo(tmp_path):
    c = Central(tmp_path / "c.db")
    c.register_document("REPORT", "Report", text_of(FILES["report.docx"]))
    assert c.reported_copy(None, PICTURES["page.png"], "a chat group") == (["REPORT"], "")


def words(*rows):
    """Tesseract's table for words at (line, x, y, width, height, text)."""
    return "header\n" + "\n".join(f"5\t1\t1\t{line}\t1\t{i}\t{x}\t{y}\t{w}\t{h}\t90\t{t}" for i, (line, x, y, w, h, t) in enumerate(rows))


def test_rows_of_a_table_are_put_together_from_columns_and_prose_is_left_alone():
    cells = [["Item", "Qty", "Price"], ["Oak board", "2", "855.44"], ["Glass", "31", "9.10"]]
    down = [(3 * c + r, 200 * c, 40 * r + c, 60, 12, cells[r][c]) for c in range(3) for r in range(3)]     # column by column, a little skewed
    assert ocr._text(words(*down)) == "Item\tQty\tPrice\nOak board\t2\t855.44\nGlass\t31\t9.10"
    turned = [(3 * c + r, 500 - 40 * r, 200 * c, 12, 60, cells[r][c]) for c in range(3) for r in range(3)]
    turned.append((99, 380, 0, 12, 60, "End"))
    turned.append((99, 380, 65, 12, 60, "of"))                                                              # reads downwards: turned
    assert ocr._text(words(*turned)).splitlines()[:3] == ["Item\tQty\tPrice", "Oak board\t2\t855.44", "Glass\t31\t9.10"]
    two = [(n, x, 20 * r, 30, 12, t) for n, (x, r, t) in enumerate([(0, 0, "left"), (0, 1, "goes"), (0, 2, "on"), (300, 0, "right"), (300, 1, "column")])]
    assert ocr._text(words(*two)) == "left\ngoes\non\nright\ncolumn"                                       # two text columns are not a table
    assert ocr._text("header\n") == ""


def test_hostile_and_unreadable_pictures_are_refused(monkeypatch):
    png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
    monkeypatch.setattr(ocr, "program", lambda: "tesseract")
    ran = []

    def run(cmd, **kw):
        ran.append(kw["timeout"])
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])
    monkeypatch.setattr(ocr.subprocess, "run", run)
    for data, why in ((png + struct.pack(">II", 60000, 60000), "too large"), (png + struct.pack(">II", 0, 5), "too large"),
                      (b"\xff\xd8\xff\xe0", "damaged"), (b"\x89PNG\r\n\x1a\n", "damaged"), (b"\xff\xd8\xff\xe0\0\x02\xff\xc0\0\x11\x08\xff\xff\xff\xff", "too large")):
        with pytest.raises(Unreadable, match=why):
            text_of(data, ocr=True)
    assert ran == []                                            # none of these reached Tesseract
    with pytest.raises(Unreadable, match="too long"):
        text_of(png + struct.pack(">II", 100, 100), ocr=True)
    assert ran == [60]


def test_without_tesseract_the_reason_is_given_and_a_scanned_pdf_stays_empty(monkeypatch):
    monkeypatch.setattr(ocr, "program", lambda: None)
    with pytest.raises(Unreadable, match="Tesseract is installed"):
        text_of(PICTURES["page.png"], ocr=True)
    assert text_of(scanned_pdf(300, 300, b"\xff" * 90000), ocr=True) == ""


def test_the_device_app_never_reads_pictures(tmp_path, monkeypatch):
    def never(*a, **k):
        raise AssertionError("a picture was read on a person's device")
    monkeypatch.setattr(ocr, "read", never)
    monkeypatch.setattr(ocr, "read_pdf", never)
    assert not TYPES & {".png", ".jpg", ".jpeg", ".heic", ".webp"}
    with pytest.raises(Unreadable, match="a picture"):
        text_of(PICTURES["page.png"])
    (tmp_path / "photo.png").write_bytes(PICTURES["page.png"])
    (tmp_path / "renamed.txt").write_bytes(PICTURES["page.png"])
    (tmp_path / "scan.pdf").write_bytes(scanned_pdf(300, 300, b"\xff" * 90000))
    stats = Agent(index(), tmp_path / "outbox", [tmp_path], power=lambda: False, sleep=lambda s: None).scan_once()
    assert stats["findings"] == 0 and stats["unreadable"] == 1       # the renamed picture; photo.png is not even opened
