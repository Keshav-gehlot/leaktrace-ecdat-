"""Reading the text of real files. tests/formats.zip holds one synthetic report, one deck and one
table saved in each format by LibreOffice 24.2 (Access files: the Jackcess 4.0.8 library)."""
import base64
import io
import struct
import zipfile
from pathlib import Path

import pytest
from test_central import ADMIN, DIST, LOGK, MARK, call
from test_leakwatch import FakeWeb, synthetic_doc

from leaktrace import extract, testmark
from leaktrace.agent import Agent
from leaktrace.central import Central, make_server
from leaktrace.extract import Unreadable, is_plain, text_of
from leaktrace.leakwatch import Index, scan
from leaktrace.merkle import DEFAULT_HASHER, MerkleLog

with zipfile.ZipFile(Path(__file__).with_name("formats.zip")) as z:
    FILES = {n: z.read(n) for n in z.namelist()}
STEMS = ("report", "deck", "table")


def index_of(name):
    ix = Index()
    ix.register(name, text_of(FILES[name]))
    return ix


@pytest.mark.parametrize("name", sorted(FILES))
def test_a_copy_is_recognised_in_every_other_format(name):
    same = [n for n in FILES if n.split(".")[0] == name.split(".")[0]]
    ix = index_of(name)
    for other in same:
        [m] = ix.match(text_of(FILES[other]))
        assert m.containment > 0.95, other
    for other in set(FILES) - set(same):
        assert ix.match(text_of(FILES[other])) == [], other


def test_every_promised_format_is_covered():
    assert {n.rsplit(".", 1)[1] for n in FILES} == {"pdf", "docx", "doc", "pptx", "ppt", "xlsx", "xls", "accdb", "mdb",
                                                    "odt", "ods", "odp", "rtf", "html", "csv"}
    assert {"." + n.rsplit(".", 1)[1] for n in FILES} <= extract.TYPES


@pytest.mark.parametrize("name", ["table.xlsx", "table.xls", "table.ods", "table.accdb", "table.mdb"])
def test_dates_and_numbers_read_as_in_the_csv(name):
    words = text_of(FILES[name]).split()
    first = FILES["table.csv"].decode().splitlines()[1].split(",")
    assert [w for w in words if w in (first[1], first[4], first[5])][:3] == [first[1], first[4], first[5]]


def test_the_type_comes_from_the_content_not_the_name(tmp_path):
    (tmp_path / "holiday.txt").write_bytes(FILES["report.pdf"])
    agent = Agent(index_of("report.docx"), tmp_path / "out", [tmp_path], power=lambda: False, sleep=lambda s: None)
    assert agent.scan_once()["findings"] == 1


def make_zip(parts):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, content in parts.items():
            z.writestr(n, content)
    return b.getvalue()


@pytest.mark.parametrize("data, why", [
    (make_zip({"notes.txt": "x"}), "no reader"),
    (make_zip({"content.xml": "<a/>", "META-INF/manifest.xml": "<manifest:encryption-data/>"}), "password-protected"),
    (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", "no reader"),
    (FILES["report.pdf"][:200], "damaged"),
    (FILES["report.docx"][:2000], "damaged"),
    (FILES["report.doc"][:1500], "damaged"),
    (FILES["table.accdb"][:5000], "damaged"),
])
def test_what_cannot_be_read_is_said_so(data, why):
    with pytest.raises(Unreadable, match=why):
        text_of(data)


def test_password_protected_pdf_is_said_so():
    import pypdf
    w, out = pypdf.PdfWriter(clone_from=io.BytesIO(FILES["report.pdf"])), io.BytesIO()
    w.encrypt("secret", algorithm="AES-256")
    w.write(out)
    with pytest.raises(Unreadable, match="password-protected"):
        text_of(out.getvalue())


def test_a_missing_parser_names_the_package(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "pypdf", None)
    with pytest.raises(Unreadable, match="pypdf"):
        text_of(FILES["report.pdf"])


SHEET = "xl/worksheets/sheet1.xml"


@pytest.mark.parametrize("data", [
    make_zip({SHEET: "<c>" * 700_000}),                                             # never closed
    b"<html>" + b"<script " * 300_000,
    b"<html>" + b"<!--" * 500_000,
    make_zip({"word/document.xml": "<" + "a" * 2_000_000}),
    make_zip({SHEET: '<c t="s"><v>0</v></c>' * 100_000,                             # one long string, many times
              "xl/sharedStrings.xml": f"<si><t>{'x' * 1_000_000}</t></si>"}),
    make_zip({"word/document.xml": "<w:t>" + "y" * (extract.UNPACKED + 5_000_000)}),   # unpacks to a lot
    b"{\\rtf1 " + b"{" * 1_000_000,
], ids=["cells", "script", "comments", "tag", "strings", "bomb", "rtf"])
def test_a_crafted_file_ends_soon_and_stays_small(data):
    assert len(text_of(data)) <= extract.LIMIT


def test_files_written_by_other_programs():
    assert text_of(make_zip({"word/document2.xml": "<w:p>\n<w:r><w:t\n xml:space='preserve'>on the web</w:t></w:r></w:p>"})).strip() == "on the web"
    book = {SHEET: "<row><c\n r='A1'\n t='s'>\n<v>1</v></c><c/></row>", "xl/sharedStrings.xml": "<si/><si><t>second</t></si>"}
    assert text_of(make_zip(book)) == "second"


def test_xml_entities_are_not_expanded():
    doc = '<!DOCTYPE d [<!ENTITY a "zz"><!ENTITY b "&a;&a;">]><w:p><w:t>one &b; &amp; two</w:t></w:p>'
    assert text_of(make_zip({"word/document.xml": doc})).strip() == "one &b; & two"


def test_excel_dates_since_1904_and_times():
    styles = ('<numFmts><numFmt numFmtId="170" formatCode="dd/mm/yyyy"/><numFmt numFmtId="171" formatCode="0.0 &quot;days&quot;"/>'
              '</numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="170"/><xf numFmtId="20"/><xf numFmtId="171"/></cellXfs>')
    cells = '<row><c><v>46110</v></c><c s="1"><v>46110</v></c><c s="2"><v>0.5</v></c><c s="3"><v>46110</v></c></row>'
    book = {SHEET: cells, "xl/styles.xml": styles}
    assert text_of(make_zip(book)).split() == ["46110", "2026-03-29", "12:00:00", "46110"]
    old_mac = make_zip(book | {"xl/workbook.xml": '<workbookPr date1904="1"/>'})
    assert text_of(old_mac).split()[1] == "2030-03-30"


def test_text_encodings():
    word = "Überprüfung"
    assert text_of(word.encode("utf-8-sig")) == text_of(word.encode("utf-16")) == text_of(word.encode("cp1252")) == word
    assert text_of(("a" * 50 + "é").encode()[:-1]) == "a" * 50      # cut off in the middle of a character


def test_only_text_without_a_format_is_plain():
    plain = {n for n in FILES if is_plain(FILES[n])}
    assert plain == {"table.csv"} and is_plain(b"hello") and not is_plain(struct.pack("4I", 1, 2, 3, 4))


def test_a_public_pdf_is_found_and_logged_by_its_own_hash():
    web = FakeWeb({"https://files.example/a": (200, FILES["report.pdf"]), "https://files.example/b": (200, b"\x89PNG\r\n\x1a\n\0"),
                   "https://files.example/c": (200, FILES["deck.pptx"])})
    log = MerkleLog()
    [(url, m, i)] = scan(index_of("report.docx"), list(web.pages), web, log, 1766300000)
    assert url.endswith("/a") and i == 0
    from leaktrace.leakwatch import finding_entry
    want = finding_entry(m.doc_id, FILES["report.pdf"], url, 1766300000, log._h)
    assert log.root() == log._h(b"\0" + want)


@pytest.fixture
def server(tmp_path):
    import threading
    c = Central(tmp_path / "lt.db", clock=lambda: 1766300000, distributor=DIST, log_signer=LOGK, testmark_key=MARK,
                master_key=b"m" * 32)
    s = make_server(c, ADMIN)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield c, f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


def b64(data):
    return base64.b64encode(data).decode()


def test_office_files_through_the_server(server):
    c, url = server
    alice = c.create_account("Alice", "finance")
    tok = c.issue_user_token(alice)
    for name in ("report.pdf", "deck.pptx", "table.accdb", "report.rtf"):
        got = call(url, "/documents", ADMIN, "POST", {"doc_id": name, "title": name, "roles": ["finance"],
                                                      "filename": name, "content_b64": b64(FILES[name])})
        assert got == (200, {"registered": True, "fingerprinted": True, "note": ""})
        code, opened = call(url, "/files/" + name, tok)
        assert code == 200 and base64.b64decode(opened["content_b64"]) == FILES[name] and opened["mark"] is None
    for copy, doc in (("report.docx", "report.pdf"), ("deck.odp", "deck.pptx"), ("table.xlsx", "table.accdb")):
        code, got = call(url, "/findings/reported", ADMIN, "POST", {"content_b64": b64(FILES[copy]), "source": "mail"})
        assert code == 200 and doc in got["doc_ids"] and "unreadable" not in got


def test_a_file_that_cannot_be_checked_is_shared_and_the_admin_is_told(server):
    c, url = server
    alice = c.create_account("Alice", "finance")
    picture = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"
    code, got = call(url, "/documents", ADMIN, "POST", {"doc_id": "P", "title": "P", "roles": ["finance"],
                                                        "filename": "p.png", "content_b64": b64(picture)})
    assert code == 200 and got["fingerprinted"] is False and "no reader" in got["note"]
    assert c.fetch_file(alice, "P", "s")[2] == picture
    code, got = call(url, "/findings/reported", ADMIN, "POST", {"content_b64": b64(picture), "source": "mail"})
    assert code == 200 and got["matches"] == 0 and "no reader" in got["unreadable"]


def test_a_marked_text_pasted_into_word_still_shows_its_test_mark(server):
    c, url = server
    a, b = c.create_account("Alice"), c.create_account("Bob")
    c.register_document("DOC-A", "t", synthetic_doc(1))
    c.record_release("DOC-A", a, "s-a")
    _, copy = c.release_copy("DOC-A", b, "s-b", synthetic_doc(1))
    word = make_zip({"word/document.xml": f"<w:p><w:r><w:t>{copy}</w:t></w:r></w:p>"})
    code, got = call(url, "/identify", ADMIN, "POST", {"doc_id": "DOC-A", "content_b64": b64(word)})
    assert code == 200 and got["accounts"] == [b] and "not evidence" in got["method"]
    assert testmark.identify(text_of(word), MARK, "DOC-A", [a, b]) == [b]
