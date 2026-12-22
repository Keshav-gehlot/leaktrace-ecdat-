"""Can each file type hold letter shifts, and how many fit on its pages?

Follows scripts/page_capacity.py, which measured how often a shifted letter is misread on a drawn page.
Two things are measured here:
  1. A Word and a PowerPoint file are written with letters shifted by their own character-spacing
     setting, laid out by LibreOffice, and the letters' real positions are read back from the PDF.
  2. Positions per page (every second letter of a word, never the first or last) in the files given.

  python scripts/format_capacity.py [FILE...]   -> docs/paper/generated/format_capacity.md

Needs LibreOffice (soffice) and pypdfium2, which are not project dependencies. Nothing here says a mark
is invisible, survives a photo, or resists removal. The mark itself is not part of the product.
"""
import ctypes
import random
import re
import statistics
import subprocess
import sys
import tempfile
import zipfile
from collections import defaultdict
from pathlib import Path

import pypdfium2 as pdfium
from page_capacity import WORDS

OUT = Path(__file__).resolve().parent.parent / "docs" / "paper" / "generated" / "format_capacity.md"
MM = 25.4 / 72                                    # one point in millimetres
SHIFTS = (0.05, 0.1, 0.2, 0.4)                    # points; 0.2 pt is 0.07 mm, 0.4 pt is 0.14 mm
W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
P = ('xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
     'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
     'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"')
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
TYPE = "application/vnd.openxmlformats-officedocument."


def package(path, main, kind, parts):
    """A minimal Office file: parts is {name: (content type, xml, [(relation, target)])}."""
    links = lambda pairs: ('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(
        f'<Relationship Id="rId{i}" Type="{REL}{t}" Target="{to}"/>' for i, (t, to) in enumerate(pairs, 1)) + "</Relationships>")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' + "".join(
                       f'<Override PartName="/{n}" ContentType="{TYPE}{t}+xml"/>' for n, (t, *_) in parts.items()) + "</Types>")
        z.writestr("_rels/.rels", links([(kind, main)]))
        for n, (_, xml, rels) in parts.items():
            z.writestr(n, xml)
            if rels:
                folder, name = n.rsplit("/", 1)
                z.writestr(f"{folder}/_rels/{name}.rels", links(rels))


def runs(words, moves, run):
    """The same extra space goes before the letter (moved right) or after it (moved left), so both
    versions are equally wide. Never negative: LibreOffice ignores that on a single letter."""
    spacing = defaultdict(float)
    for (w, i), m in moves.items():
        spacing[w, i - (m > 0)] += 2 * abs(m)
    out = []
    for w, word in enumerate(words):
        for i, c in enumerate(word):
            out.append((c, spacing[w, i]))
        out.append((" ", 0))
    joined = []
    for c, s in out:
        if joined and joined[-1][1] == s:
            joined[-1][0] += c
        else:
            joined.append([c, s])
    return "".join(run(t, s) for t, s in joined)


def docx(path, words, moves):
    run = lambda t, s: (f'<w:r><w:rPr><w:rFonts w:ascii="Liberation Serif" w:hAnsi="Liberation Serif"/><w:spacing w:val="{round(20 * s)}"/>'
                        f'<w:sz w:val="22"/></w:rPr><w:t xml:space="preserve">{t}</w:t></w:r>')
    package(path, "word/document.xml", "officeDocument", {"word/document.xml": (
        "wordprocessingml.document.main", f"<w:document {W}><w:body><w:p>{runs(words, moves, run)}</w:p></w:body></w:document>", [])})


def pptx(path, words, moves):
    run = lambda t, s: (f'<a:r><a:rPr lang="en-GB" sz="2000" spc="{round(100 * s)}"><a:latin typeface="Liberation Sans"/></a:rPr><a:t>{t}</a:t></a:r>')
    group = '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>'
    box = ('<p:sp><p:nvSpPr><p:cNvPr id="2" name="t"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="600000" y="600000"/>'
           '<a:ext cx="11000000" cy="5600000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr><p:txBody><a:bodyPr wrap="square"/>'
           f'<a:p>{runs(words, moves, run)}</a:p></p:txBody></p:sp>')
    colours = "".join(f'<a:{n}><a:srgbClr val="{v}"/></a:{n}>' for n, v in zip(
        "dk1 lt1 dk2 lt2 accent1 accent2 accent3 accent4 accent5 accent6 hlink folHlink".split(), ["000000", "FFFFFF"] * 6))
    fill, line = '<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>', '<a:ln><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln>'
    font = '<a:latin typeface="Liberation Sans"/><a:ea typeface=""/><a:cs typeface=""/>'
    theme = (f'<a:theme {P} name="t"><a:themeElements><a:clrScheme name="t">{colours}</a:clrScheme><a:fontScheme name="t"><a:majorFont>{font}</a:majorFont>'
             f'<a:minorFont>{font}</a:minorFont></a:fontScheme><a:fmtScheme name="t"><a:fillStyleLst>{fill * 3}</a:fillStyleLst><a:lnStyleLst>{line * 3}</a:lnStyleLst>'
             f'<a:effectStyleLst>{"<a:effectStyle><a:effectLst/></a:effectStyle>" * 3}</a:effectStyleLst><a:bgFillStyleLst>{fill * 3}</a:bgFillStyleLst>'
             '</a:fmtScheme></a:themeElements></a:theme>')
    names = " ".join(f'{a}="{b}"' for a, b in zip("bg1 tx1 bg2 tx2 accent1 accent2 accent3 accent4 accent5 accent6 hlink folHlink".split(),
                                                 "lt1 dk1 lt2 dk2 accent1 accent2 accent3 accent4 accent5 accent6 hlink folHlink".split()))
    package(path, "ppt/presentation.xml", "officeDocument", {
        "ppt/presentation.xml": ("presentationml.presentation.main", f'<p:presentation {P}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst>'
                                 '<p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>',
                                 [("slideMaster", "slideMasters/slideMaster1.xml"), ("slide", "slides/slide1.xml"), ("theme", "theme/theme1.xml")]),
        "ppt/slides/slide1.xml": ("presentationml.slide", f"<p:sld {P}><p:cSld><p:spTree>{group}{box}</p:spTree></p:cSld></p:sld>", [("slideLayout", "../slideLayouts/slideLayout1.xml")]),
        "ppt/slideLayouts/slideLayout1.xml": ("presentationml.slideLayout", f'<p:sldLayout {P}><p:cSld><p:spTree>{group}</p:spTree></p:cSld></p:sldLayout>',
                                              [("slideMaster", "../slideMasters/slideMaster1.xml")]),
        "ppt/slideMasters/slideMaster1.xml": ("presentationml.slideMaster", f'<p:sldMaster {P}><p:cSld><p:spTree>{group}</p:spTree></p:cSld><p:clrMap {names}/>'
                                              '<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>',
                                              [("slideLayout", "../slideLayouts/slideLayout1.xml"), ("theme", "../theme/theme1.xml")]),
        "ppt/theme/theme1.xml": ("theme", theme, [])})


def to_pdf(files, folder):
    subprocess.run(["soffice", f"-env:UserInstallation=file://{folder}/profile", "--headless", "--convert-to", "pdf", "--outdir", str(folder), *map(str, files)],
                   check=True, capture_output=True, timeout=100)


def letters(pdf):
    """[(letter, x of its origin in points)] in reading order, without spaces."""
    out = []
    for page in pdfium.PdfDocument(pdf):
        text = page.get_textpage()
        for i in range(text.count_chars()):
            c = text.get_text_range(i, 1)
            if c.strip():
                x, y = ctypes.c_double(), ctypes.c_double()
                pdfium.raw.FPDFText_GetCharOrigin(text.raw, i, x, y)
                out.append((c, x.value))
    return out


def shifts():
    """Rows: format, shift asked for, positions, median and spread of the shift measured, what else moved."""
    rng, rows = random.Random(7), []
    words = [rng.choice(WORDS) for _ in range(150)]
    places = [(w, i) for w, word in enumerate(words) for i in range(1, len(word) - 1, 2)]
    at = {}
    n = 0
    for w, word in enumerate(words):
        for i in range(len(word)):
            at[w, i], n = n, n + 1
    with tempfile.TemporaryDirectory() as tmp:
        tmp, files = Path(tmp), []
        signs = {p: rng.choice((-1, 1)) for p in places}
        for kind, write in (("docx", docx), ("pptx", pptx)):
            for s in SHIFTS:
                for side in (1, -1):                # one version, and the other version of every letter
                    files.append(tmp / f"{kind}{side}-{s}.{kind}")
                    write(files[-1], words, {p: side * s * sign for p, sign in signs.items()})
        to_pdf(files, tmp)
        for kind in ("docx", "pptx"):
            for s in SHIFTS:
                a, b = (letters(tmp / f"{kind}{side}-{s}.pdf") for side in (1, -1))
                assert "".join(c for c, _ in a) == "".join(c for c, _ in b) == "".join(words), "the PDF does not hold the text letter by letter"
                delta = [(x[1] - y[1]) / 2 for x, y in zip(a, b)]
                # against the fixed neighbours, as a reader sees it
                rel = [sign * (delta[at[p]] - (delta[at[p] - 1] + delta[at[p] + 1]) / 2) for p, sign in signs.items()]
                q = statistics.quantiles(rel, n=20)
                rows.append(f"| {kind} | {s * MM:.3f} mm | {len(rel)} | {statistics.median(rel) * MM:.3f} mm | {q[0] * MM:.3f} to {q[-1] * MM:.3f} mm | "
                            f"{sum(r > 0 for r in rel) / len(rel):.1%} |")
    return rows


def positions(text):
    return sum((len(w) - 1) // 2 for w in re.findall(r"\w+", text))


def counts(files):
    """{file type: [[positions on each page with text] for each file]}, laid out by LibreOffice where it is not a PDF."""
    found = defaultdict(list)
    with tempfile.TemporaryDirectory() as tmp:
        for kind in sorted({f.suffix for f in files}):
            these, folder = [f for f in files if f.suffix == kind], Path(tmp, kind[1:])
            folder.mkdir()
            if kind != ".pdf":
                try:
                    to_pdf(these, folder)
                except (subprocess.SubprocessError, OSError) as e:
                    print(f"{kind}: LibreOffice stopped early ({type(e).__name__}); counting what it finished", file=sys.stderr)
            for f in these if kind == ".pdf" else sorted(folder.glob("*.pdf")):
                try:
                    pages = [positions(p.get_textpage().get_text_range()) for p in pdfium.PdfDocument(f)]
                except pdfium.PdfiumError:          # password-protected or damaged
                    continue
                if any(pages):
                    found[kind].append([n for n in pages if n])
    return found


def main():
    lines = ["# Letter shifts by file type", "", "Generated by `scripts/format_capacity.py`.", "",
             "## Does the file keep the shift?", "",
             "150 words, every second inner letter moved left or right (the shift is each way) with the format's own character-spacing setting, laid out by LibreOffice. "
             "The shift is measured in the PDF against the letters on both sides; page_capacity.py found 0.13 mm readable in every simulated capture. The text gets wider, by twice the shift per moved letter. Microsoft Office was **not** tested.", "",
             "| File | Shift asked for | Letters | Shift found (median) | Middle 90 % | Moved the right way |", "|---|---|---|---|---|---|", *shifts()]
    files = [Path(a) for a in sys.argv[1:]]
    if files:
        lines += ["", "## Positions per page", "", "Files with text that LibreOffice or PDFium could open; pages without text are left out. A file counts once, with its own "
                  "average page. These are public test files, many of them tiny, **not** a sample of office documents. 768 positions is what two leakers need when no "
                  "letter is misread, 3072 with one dishonest dealer (page_capacity_synthetic.md).", "",
                  "| File type | Files | Positions on an average page: median (middle half) | Files with 768 or more | Files with 3072 or more |", "|---|---|---|---|---|"]
        for kind, docs in counts(files).items():
            low, mid, high = statistics.quantiles([statistics.mean(d) for d in docs], n=4)
            enough = [sum(sum(d) >= need for d in docs) for need in (768, 3072)]
            lines.append(f"| {kind[1:]} | {len(docs)} | {mid:.0f} ({low:.0f} to {high:.0f}) | {enough[0]} | {enough[1]} |")
    OUT.write_text("\n".join([*lines, ""]), encoding="utf-8")
    print(OUT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
