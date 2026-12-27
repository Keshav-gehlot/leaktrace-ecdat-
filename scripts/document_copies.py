"""Makes the copies for people who do not read Markdown: docs/LeakTrace_Project_Document.pdf, docs/LeakTrace_How_It_Works.docx and the
eight documents of Review 1 as Word files. Run it after every change to one of them:

    python scripts/document_copies.py

Needs pandoc, pdftotext (poppler) and Node with Playwright, which are not project dependencies. The PDF is printed three times: to learn
the page numbers of the contents, to print them, and to see that nothing moved. The slides and the three forms have no Markdown source.
"""
import html
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS, WEB = ROOT / "docs", ROOT / "src" / "leaktrace" / "web"
SOURCE, OUT = DOCS / "PROJECT_DOCUMENT.md", DOCS / "LeakTrace_Project_Document.pdf"
GUIDE = DOCS / "LeakTrace_How_It_Works.docx"
REVIEW, ONLINE = DOCS / "review1", "https://github.com/Keshav-gehlot/leaktrace-ecdat-/blob/main/"

CSS = """
@font-face{font-family:Geist;src:url(%(web)s/geist.woff2);font-weight:100 900}
@font-face{font-family:"JetBrains Mono";src:url(%(web)s/jetbrains-mono.woff2);font-weight:100 800}
@page{size:A4;margin:17mm 18mm 19mm;@bottom-left{content:"%(foot)s";font:7.5pt Geist;color:#5b6b70}@bottom-right{content:counter(page);font:7.5pt Geist;color:#5b6b70}}
@page cover{margin:0;@bottom-left{content:none}@bottom-right{content:none}}
*{box-sizing:border-box}body{margin:0;font:9.4pt/1.5 Geist,sans-serif;color:#16212c;-webkit-print-color-adjust:exact}
#cover{page:cover;height:297mm;padding:46mm 24mm 22mm;background:#101719;color:#e8eeee;display:flex;flex-direction:column}
#cover .where{font:8.5pt "JetBrains Mono";color:#55a69b;letter-spacing:.06em}#cover h1{font-size:30pt;line-height:1.15;margin:7mm 0 4mm;letter-spacing:-.02em}
#cover .what{font-size:12pt;color:#b9c6c6;max-width:135mm}#cover .foot{margin-top:auto;border-top:1px solid #2f4246;padding-top:5mm;color:#b9c6c6}#cover .foot strong{color:#d3a37f}
#toc h2{margin-top:0}#toc a{break-inside:avoid;display:flex;justify-content:space-between;color:inherit;text-decoration:none;font-size:8.3pt;line-height:1.42;padding-left:6mm}
#toc a.l2{font-weight:600;font-size:8.8pt;margin-top:1.15mm;padding-left:0}
h2{font-size:17pt;line-height:1.2;letter-spacing:-.01em;margin:9mm 0 4mm;padding-bottom:2mm;border-bottom:1.5px solid #397c78;break-after:avoid}
h2.new,#toc{break-before:page}h2.new{margin-top:0}h3{font-size:11.5pt;margin:6mm 0 2mm;break-after:avoid}h4{font-size:9.8pt;margin:4mm 0 1.5mm;break-after:avoid}
p{margin:0 0 2.6mm;orphans:3;widows:3}p:has(+figure),p:has(+table){break-after:avoid}ul,ol{margin:0 0 3mm;padding-left:6mm}li{margin-bottom:.8mm}
a{color:#2b6763}code{font:8pt "JetBrains Mono";background:#eef3f2;padding:.2mm .8mm;border-radius:2px;overflow-wrap:anywhere}
pre{background:#eef3f2;border-radius:3px;padding:3mm;break-inside:avoid;white-space:pre-wrap}pre code{background:none;padding:0}
table{width:100%%;border-collapse:collapse;margin:2mm 0 4mm;font-size:8.4pt;line-height:1.4}th{text-align:left;border-bottom:1.5px solid #397c78}
th,td{padding:1.4mm 3mm 1.4mm 0;vertical-align:top}td{border-bottom:.5px solid #cfdad9}tr{break-inside:avoid}thead{display:table-header-group}
figure{margin:3mm 0 5mm;text-align:center;break-inside:avoid}img{max-width:100%%;max-height:%(tall)s}figcaption{font-size:8pt;color:#5b6b70;margin-top:1.5mm}
"""
PRINT = """const {chromium}=require('playwright');(async()=>{const b=await chromium.launch();const p=await b.newPage();
await p.goto('file://%s',{waitUntil:'load'});await p.evaluate(()=>document.fonts.ready);
await p.pdf({path:'%s',preferCSSPageSize:true,printBackground:true,tagged:true,outline:true});await b.close();})();"""


def plain(text: str) -> str:
    return "".join(c for c in html.unescape(re.sub(r"<[^>]+>", "", text)).lower() if c.isalnum())


def find(heads: list, pages: list[str]) -> dict[str, int]:
    """The page each heading stands on: looked for in their order, after the contents."""
    at, found = 0, {}
    lines = [[plain(x) for x in page.splitlines() if x.strip()] for page in pages]
    while at < len(pages) - 1 and plain(heads[0][2]) not in lines[at] or at < 2:
        at += 1
    for _, name, text in heads:
        want = plain(text)
        while not any(x == want or len(x) > 20 and want.startswith(x) for x in lines[at]):
            at += 1             # an IndexError here means that a heading was not printed
        found[name] = at + 1
    return found


def word(source: Path, out: Path, style: Path) -> None:
    """One Markdown file as a Word file that looks like ``style``. Links to other files of the project lead to GitHub."""
    def online(m: re.Match) -> str:
        name, _, part = m[2].partition("#")
        return f"{m[1]}{ONLINE}{(source.parent / name).resolve().relative_to(ROOT).as_posix()}{'#' + part if part else ''})"
    text = re.sub(r"(?<!!)(\[[^\]]*\]\()(?!https?:|mailto:|#)([^)\s]+)\)", online, source.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        new = Path(tmp, out.name)
        subprocess.run(["pandoc", "-f", "markdown", "-o", str(new), f"--resource-path={source.parent}", f"--reference-doc={style}"],
                       input=text, text=True, encoding="utf-8", check=True)
        out.write_bytes(new.read_bytes())
    print(out.name)


def pdf_of_the_project_document() -> None:
    body = subprocess.run(["pandoc", "-f", "gfm", "-t", "html5", "--no-highlight", "--wrap=none", str(SOURCE)],
                          capture_output=True, text=True, check=True, encoding="utf-8").stdout
    first, rest = body.split("<h2", 1)
    rest, facts = "<h2" + rest, re.findall(r"<p>.*?</p>", first, re.DOTALL)
    date = re.search(r"As of (\d+ \w+ \d{4})", first)[1]
    rest = re.sub(r'<p>(<img [^>]*?alt="([^"]*)"[^>]*>)</p>', r"<figure>\1<figcaption>\2</figcaption></figure>", rest)
    heads = [h for part in rest.split('<h2 id="appendix')[:1] for h in re.findall(r'<h([23]) id="([^"]+)">(.*?)</h\1>', part, re.DOTALL)]
    heads += re.findall(r'<h(2) id="(appendix[^"]*)">(.*?)</h2>', rest, re.DOTALL)
    for n in range(1, 12):      # the long chapters begin on a new page
        rest = re.sub(rf'<h2 (id="{n}-)', r'<h2 class="new" \1', rest, count=1)
    cover = ('<section id="cover"><div class="where">SRMIST · M.Tech major project</div><h1>LeakTrace + ECDAT</h1><div class="what">Complete project '
             f'document: architecture, database, deployment, installation and novelty</div><div class="foot">{"".join(facts)}</div></section>')
    css = CSS % {"web": WEB.as_uri(), "foot": f"LeakTrace + ECDAT: complete project document, {date}", "tall": "212mm"}
    with tempfile.TemporaryDirectory() as tmp:
        page, pdf, at = Path(tmp, "document.html"), Path(tmp, "document.pdf"), {}
        for _ in range(3):          # a third time only to see that nothing moves any more
            toc = "".join(f'<a class="l{level}" href="#{name}"><span>{text}</span><span>{at.get(name, 0)}</span></a>' for level, name, text in heads)
            page.write_text(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><base href="{DOCS.as_uri()}/"><title>LeakTrace + ECDAT: complete '
                            f'project document</title><style>{css}</style></head><body>{cover}<nav id="toc"><h2>Contents</h2>{toc}</nav>{rest}</body></html>',
                            encoding="utf-8")
            subprocess.run(["node", "-e", PRINT % (page, pdf)], check=True)
            text = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True, check=True, encoding="utf-8").stdout
            now = find(heads, text.split("\f"))
            stable, at = now == at, now
        assert stable, "the page numbers moved between the two prints"
        OUT.write_bytes(pdf.read_bytes())
    print(f"{OUT.name}: {len(text.split(chr(12))) - 1} pages, {len(heads)} headings")


def main() -> None:
    pdf_of_the_project_document()
    word(DOCS / "HOW_IT_WORKS.md", GUIDE, GUIDE)
    for name in ("architecture", "backlog", "demo_script", "functional", "retrospective", "test_cases", "trl_declaration", "ui_design"):
        word(REVIEW / f"{name}.md", REVIEW / "submission" / f"LeakTrace_Review1_{name}.docx", REVIEW / "submission" / "reference.docx")


if __name__ == "__main__":
    main()
