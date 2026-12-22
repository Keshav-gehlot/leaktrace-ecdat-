"""Copies that people hand in: saved mails, zip archives and folders of them, and the alert sent about a match."""
import base64
import json
import struct
import threading
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from leaktrace import alerts, cli
from leaktrace.central import make_server
from leaktrace.extract import FILES as MOST, Unreadable, inside, text_of

from test_central import ADMIN, SHA, call, open_central
from test_extract import FILES, make_zip
from test_leakwatch import synthetic_doc


@pytest.fixture
def central(tmp_path):
    c = open_central(tmp_path / "c.db")
    c.register_document("REPORT", "Report", text_of(FILES["report.docx"]))
    c.register_document("TABLE", "Table", text_of(FILES["table.xlsx"]))
    c.register_document("OTHER", "Other", synthetic_doc(9))
    return c


@pytest.fixture
def url(central):
    srv = make_server(central, ADMIN, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def mail(*files, body="See attached.", charset="utf-8"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "a@example.org", "b@example.org", "Numbers"
    m.set_content(body, charset=charset)
    for name, data in files:
        if isinstance(data, EmailMessage):
            m.add_attachment(data)
        else:
            m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m


def compound_file(tree):
    """A minimal Compound File, the container of .msg: every stream is padded to 4096 bytes with spaces, so there is no mini stream."""
    entries, streams = [], []      # [name, kind, right sibling, child, first sector, size]

    def add(level):
        first = last = None
        for name, v in level.items():
            i = len(entries)
            entries.append([name, 1 if isinstance(v, dict) else 2, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0])
            if last is not None:
                entries[last][2] = i
            first, last = i if first is None else first, i
            if isinstance(v, dict):
                entries[i][3] = add(v)
            else:
                streams.append((i, v.ljust(4096)))
        return 0xFFFFFFFF if first is None else first
    entries.append(["Root Entry", 5, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFE, 0])
    entries[0][3] = add(tree)
    folders = -(-len(entries) // 4)
    fat, body = [0xFFFFFFFD] + [i + 2 for i in range(folders - 1)] + [0xFFFFFFFE], b""
    for i, data in streams:
        n, at = -(-len(data) // 512), len(fat)
        entries[i][4:] = [at, len(data)]
        fat += [at + j + 1 for j in range(n - 1)] + [0xFFFFFFFE]
        body += data.ljust(512 * n, b"\0")
    assert len(fat) <= 128
    head = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(10)
            + struct.pack("<IIIIIIII", 1, 1, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0) + struct.pack("<I", 0)).ljust(512, b"\xff")
    table = b"".join(struct.pack("<64sHBBIII16sIQQIQ", n.encode("utf-16-le"), 2 * len(n) + 2, k, 1, 0xFFFFFFFF, r, c, b"", 0, 0, 0, s, z)
                     for n, k, r, c, s, z in entries).ljust(512 * folders, b"\0")
    return head + struct.pack("<128I", *fat, *[0xFFFFFFFF] * (128 - len(fat))) + table + body


def test_files_attached_to_a_mail_are_matched_one_by_one(central):
    m = mail(("r.pdf", FILES["report.pdf"]), ("t.csv", FILES["table.csv"])).as_bytes()
    hits, why = central.reported_copy(None, m, "mail")
    assert (sorted(hits), why) == (["REPORT", "TABLE"], "")
    found = [json.loads(d) for (d,) in central.db.q("SELECT detail FROM events WHERE kind='finding.reported'")]
    assert len({f["sha384"] for f in found}) == 2 and len({f["inside"] for f in found}) == 1    # which file, and in which mail


def test_a_mail_forwarded_as_an_attachment_and_a_document_pasted_as_the_body_are_matched(central):
    forwarded = mail(("", mail(("r.docx", FILES["report.docx"])))).as_bytes()
    assert central.reported_copy(None, forwarded, "m") == (["REPORT"], "")
    pasted = mail(body=synthetic_doc(9), charset="utf-8").as_bytes()
    assert central.reported_copy(None, pasted, "m") == (["OTHER"], "")


def test_an_outlook_mail_is_opened(central):
    body, html = "__substg1.0_1000001F", "__substg1.0_10130102"
    attached = {"__attach_version1.0_#00000000": {"__substg1.0_37010102": FILES["report.docx"]}}
    msg = compound_file({"__properties_version1.0": b"", body: "Hello".encode("utf-16-le")} | attached)
    assert central.reported_copy(None, msg, "outlook")[0] == ["REPORT"]
    only_html = compound_file({"__properties_version1.0": b"", html: b"<html><body><p>Only here</p></body></html>"})
    assert [text_of(p).strip() for p in inside(only_html)] == ["Only here"]


def test_an_archive_is_opened_and_what_could_not_be_read_is_said(central):
    z = make_zip({"a/report.odt": FILES["report.odt"], "deep.zip": make_zip({"t.xlsx": FILES["table.xlsx"]}), "x.bin": b"\0" * 50})
    hits, why = central.reported_copy(None, z, "drive")
    assert sorted(hits) == ["REPORT", "TABLE"]
    assert why == "1 of the 3 parts of this file were not read (no reader for this file type)"


def test_an_office_file_is_not_taken_apart_and_a_plain_text_is_not_taken_for_a_mail():
    for name in ("report.docx", "deck.pptx", "table.xlsx", "report.odt", "report.doc", "table.xls", "report.pdf", "table.csv"):
        assert inside(FILES[name]) == [FILES[name]]
    for text in (b"Note: buy milk\n\nFrom: here", b"From: Alice\nI was thinking\n\nMIME-Version: 1.0", b""):
        assert inside(text) == [text]


def test_archives_that_try_to_exhaust_the_server_are_cut_off():
    bomb = make_zip({f"{i}.txt": b"\0" * (30 * 1024 * 1024) for i in range(4)})
    assert len(bomb) < 200_000
    got = inside(bomb)
    assert len(got) == 3 and "too large" in str(got[-1])
    deep = b"end"
    for _ in range(6):
        deep = make_zip({"a.zip": deep})
    assert [str(p) for p in inside(deep)] == ["too many mails or archives inside each other"]
    many = inside(make_zip({f"{i}.txt": b"x" for i in range(MOST + 50)}))
    assert len(many) == MOST + 1 and "more than" in str(many[-1])
    nested = b"From: a\nMIME-Version: 1.0\n" + b"".join(b"Content-Type: multipart/mixed; boundary=%d\n\n--%d\n" % (i, i) for i in range(5000))
    assert all(isinstance(p, (bytes, Unreadable)) for p in inside(nested))


def test_a_folder_of_exports_is_handed_in_from_the_command_line(central, url, tmp_path, monkeypatch, capsys):
    folder = tmp_path / "dlp"
    (folder / "mails").mkdir(parents=True)
    (folder / "mails" / "one.eml").write_bytes(mail(("r.pdf", FILES["report.pdf"])).as_bytes())
    (folder / "holiday.txt").write_text("nothing to see " * 40)
    monkeypatch.delenv("LEAKTRACE_TOKEN", raising=False)
    monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", ADMIN)
    assert cli.main(["report", "--server", url, "--source", "Drive DLP export", str(folder)]) == 0
    out = capsys.readouterr().out
    assert "one.eml: matches REPORT" in out and "holiday.txt: no match" in out
    assert json.loads(out.splitlines()[-1]) == {"files": 2, "matched": 1, "not_handed_in": 0}
    assert central.db.q("SELECT count(*) FROM events WHERE kind='report.received'") == [(2,)]
    monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", "wrong")
    assert cli.main(["report", "--server", url, "--source", "x", str(folder)]) == 1
    assert '"not_handed_in": 2' in capsys.readouterr().out


def test_an_alert_names_the_document_and_nothing_about_a_person(central):
    got = []

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    central.alert = alerts.webhook(f"http://127.0.0.1:{srv.server_address[1]}/secret-path")
    alice = central.create_account("Alice Example", "finance")
    dev, _ = central.enrol_device(alice, "alice-laptop")
    index = central.device_finding(dev, alice, {"doc_id": "REPORT", "sha384": SHA, "containment": 0.9, "seen_at": 5,
                                                "path": "Downloads/private name.docx"})
    central.public_finding({"doc_id": "TABLE", "sha384": SHA, "containment": 0.9, "seen_at": 5, "source": "https://pastes.example/1"})
    central.alert.waiting.join()
    srv.shutdown()
    texts = [json.loads(b) for b in got]
    assert [set(t) for t in texts] == [{"text"}] * 2
    assert f"document REPORT was found on a device (alert {index})" in texts[0]["text"] and "not proof" in texts[0]["text"]
    assert "document TABLE was found on a public page" in texts[1]["text"]
    for secret in ("Alice", "laptop", "private name", "pastes", SHA):
        assert secret not in str(texts)


def test_no_alert_for_a_finding_that_was_not_stored(central):
    sent = []
    central.alert = lambda *a: sent.append(a)

    def fails():
        central._event("finding.public", {"x": 1}, doc_id="REPORT")
        raise RuntimeError("disk full")
    with pytest.raises(RuntimeError):
        central._tx(fails)
    central.create_account("Bob")
    assert sent == []


def test_a_failing_webhook_is_tried_three_times_and_its_address_stays_secret(capsys):
    tries = []

    def post(url, body):
        tries.append(url)
        raise OSError(f"cannot reach {url}")
    send = alerts.webhook("https://chat.example/hook/secret-path", post=post, wait=0)
    send("finding.device", "D", 7)
    send.waiting.join()
    said = capsys.readouterr().err
    assert len(tries) == 3 and "alert 7 could not be sent" in said and "secret-path" not in said


@pytest.mark.parametrize("url", ["http://chat.example/hook", "file:///etc/passwd", "ftp://x/y", "chat.example"])
def test_an_alert_address_without_encryption_is_refused(url):
    with pytest.raises(ValueError, match="https"):
        alerts.webhook(url)


def test_a_mail_sent_over_http_is_matched(central, url):
    body = {"content_b64": base64.b64encode(mail(("r.docx", FILES["report.docx"])).as_bytes()).decode(), "source": "inbox"}
    assert call(url, "/findings/reported", ADMIN, "POST", body) == (200, {"matches": 1, "doc_ids": ["REPORT"]})
