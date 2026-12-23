"""Documents that people may only look at: pages as pictures with their name on them (viewer.py)."""
import base64
import io
import json
import shutil
import sqlite3

import pytest
from test_central import DIST, LOGK, POLICY, dbpath  # noqa: F401 (a fixture: SQLite and, if set up, PostgreSQL)
from test_leakwatch import synthetic_doc
from test_mail import Clock, http
from test_services import serve

pytest.importorskip("pypdfium2")
from PIL import Image, ImageChops, ImageDraw  # noqa: E402

from leaktrace import ocr, sharing, viewer  # noqa: E402
from leaktrace.central import AccessDenied, Central, CentralError  # noqa: E402

DAY = 86400


def paper(text: str, color="white"):
    p = Image.new("RGB", (1240, 1754), color)
    ImageDraw.Draw(p).text((120, 160), text, fill="black", font=viewer._font(40))
    return p


def pdf(*texts: str) -> bytes:
    out = io.BytesIO()
    first, *rest = [paper(t) for t in texts]
    first.save(out, "PDF", save_all=True, append_images=rest, resolution=150)
    return out.getvalue()


def png(p) -> bytes:
    out = io.BytesIO()
    p.save(out, "PNG")
    return out.getvalue()


def picture(page: dict):
    return Image.open(io.BytesIO(base64.b64decode(page["png_b64"]))).convert("RGB")


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.asha, c.ben = c.create_account("Asha Rao", "finance"), c.create_account("Ben", "sales")
    c.register_document("PLAN", "Plan", content=pdf("First page of the plan", "Second page of the plan"), filename="plan.pdf")
    c.register_document("NOTE", "Note", synthetic_doc(1))
    return c


def released(c, who):
    return [e for e in c.timeline(who) if e["kind"] == "document.released"]


def test_no_file_leaves_the_server_but_the_pages_can_be_seen(c):
    sharing.share(c, "PLAN", "person", c.asha, look_only=True)
    with pytest.raises(AccessDenied, match="look at this document in the console, but not save"):
        c.fetch_file(c.asha, "PLAN", "s1")
    assert c.timeline(c.asha)[-1]["detail"]["why"] == "look only" and released(c, c.asha) == []
    one = c.view_page(c.asha, "PLAN", "a", 1)
    two = c.view_page(c.asha, "PLAN", "a", 2)
    assert (one["page"], one["pages"], one["shown_as"], two["page"], one["ends"]) == (1, 2, "pdf", 2, None)
    assert abs(picture(one).width - viewer.WIDTH) <= 1 and picture(one).height > 1754 and ImageChops.difference(picture(one), picture(two)).getbbox()
    [r] = released(c, c.asha)                                              # one receipt for a session, not one per page
    assert r["detail"]["session_id"] == "view:a" and one["log_index"] == two["log_index"] == r["log_index"]
    c.view_page(c.asha, "PLAN", "b", 1)
    assert len(released(c, c.asha)) == 2 and c.verify_log()
    with pytest.raises(AccessDenied, match="not shared"):
        c.view_page(c.ben, "PLAN", "a", 1)                                 # somebody else's session does not help
    assert released(c, c.ben) == []


def test_the_page_says_who_looks_and_when(c):
    if not ocr.program():
        pytest.skip("needs Tesseract to read the picture")
    sharing.share(c, "PLAN", "person", c.asha, look_only=True)
    seen = " ".join(ocr.read(base64.b64decode(c.view_page(c.asha, "PLAN", "a", 1)["png_b64"])).split())
    assert "First page of the plan" in seen and f"Shown to Asha Rao (person {c.asha}) on 15 Jan 2027" in seen


def test_the_name_lies_across_the_whole_page():
    white = Image.new("RGB", (1240, 1754), "white")
    out = Image.open(io.BytesIO(viewer.stamp(white, *viewer.labels("Asha Rao", 5, 1.8e9, 7))))
    marks = ImageChops.difference(out.crop((0, 0, 1240, 1754)), white).convert("L")
    for x in range(0, 1240, 310):                                          # no quarter by quarter piece can be cut out without it
        for y in range(0, 1754, 440):
            assert marks.crop((x, y, min(x + 310, 1240), min(y + 440, 1754))).getbbox(), (x, y)
    assert marks.getextrema()[1] < 40                                      # and it stays faint enough to read the page
    assert viewer.labels("आशा", 5, 1.8e9, 7)[0].startswith("person 5  ")  # letters the font lacks would be empty boxes


def test_nothing_is_shown_after_the_end(c):
    t = int(c.clock())
    sharing.share(c, "PLAN", "person", c.asha, t + DAY, look_only=True)
    assert c.view_page(c.asha, "PLAN", "a", 1)["ends"] == t + DAY
    c.clock.now = t + DAY
    for page in (1, 2):
        with pytest.raises(AccessDenied, match="has ended"):
            c.view_page(c.asha, "PLAN", "a", page)
    assert c.files_for(c.asha)[0]["ended"]


def test_a_right_to_save_counts_more_than_one_to_look(c):
    t = int(c.clock())
    sharing.share(c, "PLAN", "role", "finance", look_only=True)
    sharing.share(c, "PLAN", "person", c.asha, t + DAY)
    assert [(f["look_only"], f["ends"]) for f in c.files_for(c.asha)] == [(False, t + DAY)]
    assert c.fetch_file(c.asha, "PLAN", "s")[1] == "plan.pdf" and c.view_page(c.asha, "PLAN", "a", 1)["pages"] == 2
    c.clock.now = t + DAY                                                  # what is left is the right to look
    assert [(f["look_only"], f["ended"]) for f in c.files_for(c.asha)] == [(True, False)]
    with pytest.raises(AccessDenied, match="not save"):
        c.fetch_file(c.asha, "PLAN", "t")
    assert c.view_page(c.asha, "PLAN", "a", 1)["ends"] is None
    assert c.documents()[1]["shared"][0]["look_only"] is True


def test_the_other_ways_out_are_closed_too(c):
    from leaktrace import mail
    sharing.share(c, "NOTE", "person", c.asha)
    sharing.share(c, "NOTE", "person", c.ben, look_only=True)
    where = mail.addresses(c)
    c.answer_notice(c.asha, None, c.notice(c.asha, None)["version"], "agreed")
    with pytest.raises(PermissionError, match="Ben may not open"):
        mail.send(c, c.asha, [where[c.ben]], "the note", "", [("note.txt", synthetic_doc(1).encode())])
    with pytest.raises(AccessDenied, match="not save"):                    # what a key request asks first
        c._stored(c.ben, "NOTE", "x", held=True)
    c.db.q("INSERT INTO settings VALUES ('key_requests_only', 'yes')")     # documents leave by key request only: then no pages either
    with pytest.raises(CentralError, match="Key requests"):
        c.view_page(c.ben, "NOTE", "a", 1)


def test_text_and_pictures_are_shown_too(c):
    long = "\n".join(f"line {i} " + "word " * (i % 40) for i in range(200))
    shown, pages, kind, note = viewer.draw(long.encode(), "a.txt", 1)
    assert kind == "text" and pages > 3 and note == "" and shown.size == (viewer.WIDTH, viewer.HEIGHT)
    assert all(viewer._font(viewer.SIZE).getlength(x) <= viewer.WIDTH - 2 * viewer.MARGIN for x in viewer._lines(long + "\n" + "f" * 900))
    assert "".join(viewer._lines("f" * 900)) == "f" * 900                  # a long hash is broken, not cut off
    small = viewer.draw(png(Image.new("RGB", (300, 200), "red")), "p.png", 1)
    assert small[1:3] == (1, "picture") and small[0].width == viewer.WIDTH
    assert "empty boxes" in viewer.draw("यह एक गोपनीय दस्तावेज़ है".encode(), "h.txt", 1)[3]
    for content, name, page, why in ((b"%PDF-1.7 broken", "x.pdf", 1, "damaged"), (b"\x89PNG broken", "x.png", 1, "damaged"),
                                     (b"PK\x03\x04", "x.docx", 1, "cannot be shown"), (long.encode(), "a.txt", 999, "no such page"), (long.encode(), "a.txt", 0, "no such page")):
        with pytest.raises(viewer.CannotShow, match=why):
            viewer.draw(content, name, page)


@pytest.mark.parametrize("name", ["report.docx", "report.doc", "report.odt", "deck.pptx", "table.xlsx"])
def test_an_office_file_keeps_its_look_when_libreoffice_is_there(name, monkeypatch):
    from test_extract import FILES
    content = FILES[name]
    if shutil.which("soffice"):
        assert viewer.draw(content, name, 1)[2] == "pdf"
    viewer._pdf_from.cache_clear()
    monkeypatch.setattr(viewer, "_office", lambda: None)
    kind, note = viewer.draw(content, name, 1)[2:]
    assert kind == "text" and "without its layout" in note


def test_over_the_network(c):
    sharing.share(c, "PLAN", "person", c.asha, look_only=True)
    token = c.issue_user_token(c.asha)
    with serve(c) as url:
        assert http(url, token, "GET", "/files/PLAN/view")[0] == 403         # first the privacy notice
        c.answer_notice(c.asha, None, c.notice(c.asha, None)["version"], "agreed")
        status, page = http(url, token, "GET", "/files/PLAN/view?page=2&session=abc")
        assert status == 200 and page["page"] == 2 and abs(picture(page).width - viewer.WIDTH) <= 1
        assert http(url, token, "GET", "/files/PLAN")[0] == 403 and http(url, "wrong", "GET", "/files/PLAN/view")[0] == 401
        assert http(url, token, "GET", "/files/PLAN/view?page=x")[0] == 400 and http(url, token, "GET", "/files/PLAN/view?page=9")[0] == 400


def test_a_database_from_before_gets_the_new_column(tmp_path):
    path = tmp_path / "old.db"
    Central(path, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32).register_document("PLAN", "Plan", synthetic_doc(1), roles=["finance"])
    db = sqlite3.connect(path)
    db.executescript("CREATE TABLE s2(doc_id TEXT NOT NULL REFERENCES documents(doc_id), kind TEXT NOT NULL, who TEXT NOT NULL, ends BIGINT, "
                     "PRIMARY KEY (doc_id, kind, who)); INSERT INTO s2 SELECT doc_id, kind, who, ends FROM shares; DROP TABLE shares; ALTER TABLE s2 RENAME TO shares;")
    db.close()
    c = Central(path, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    assert c.documents()[0]["shared"] == [{"kind": "role", "who": "finance", "name": "finance", "ends": None, "ended": False, "look_only": False}]
    assert json.dumps(c.documents())
