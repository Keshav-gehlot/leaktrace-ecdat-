"""The bugs found on 25 and 26 Dec 2026, one test or more for each, with the steps that showed them."""
import argparse
import copy
import dataclasses
import datetime
import http.client
import io
import json
import queue
import shutil
import socket
import struct
import subprocess
import threading
import types
import zipfile
from pathlib import Path

import pytest
from test_central import DIST, LOGK, POLICY, dbpath  # noqa: F401 (dbpath is a fixture: SQLite and, if set up, PostgreSQL)
from test_leakwatch import synthetic_doc
from test_mail import Clock
from test_personal import c as personal_c, give, turn  # noqa: F401 (a fixture)

from ecdat import scan as ecdat_scan
from ecdat.__main__ import main as ecdat_main
from ecdat import binary
from leaktrace import (cli, connect, device_app, evidence, handin, lettermark, mail, ocr, personal, renewal, sharing, update, viewer, webwatch,
                       witness as witnesses, wording, workspaces)
from leaktrace.agent import _http
from leaktrace.central import Central, CentralError, _seal, _token_hash, make_server
from leaktrace.extract import Unreadable, inside, text_of
from leaktrace.receipts import key_id

TEXT = synthetic_doc(3)


def server(path, clock=None, **policy):
    x = Central(path, clock=clock or Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    if not x.db.q("SELECT 1 FROM accounts LIMIT 1"):
        x.set_policy(POLICY | policy)
    return x


@pytest.fixture
def x(dbpath):  # noqa: F811
    handin._lately.clear()
    return server(dbpath)


@pytest.fixture
def door(x):
    s = make_server(x, "t" * 20)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


# --- 1: the server starts again after a receipt was erased
@pytest.mark.parametrize("how", ["person erased", "keeping time over"])
def test_the_server_starts_again_after_a_receipt_was_erased(x, dbpath, how):  # noqa: F811
    a = x.create_account("Ann")
    x.register_document("D", "t", TEXT)
    x.record_release("D", a, "s1")
    if how == "person erased":
        x.erase_account(a, now=True)
    else:
        x.clock.now += 86400 * 4000
        x.purge()
    assert x.db.q("SELECT erased FROM events WHERE kind='document.released'") == [(1,)]
    x.db.conn.close()
    assert server(dbpath, x.clock).verify_log()


# --- 2: what a stranger can send
def ask(door, head, body=b""):
    with socket.create_connection(door.server_address, timeout=20) as k:
        k.sendall(head + body)
        return k.recv(100).split(b"\r\n")[0]


def test_a_request_without_an_end_or_nested_without_end_is_refused(door):
    assert b" 400 " in ask(door, b"POST /verify HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n", b"a" * 1000)
    deep = b"[" * 200_000
    assert b" 400 " in ask(door, b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(deep), deep)


def test_a_silent_connection_is_closed_on_the_main_door_too(door, monkeypatch):
    assert door.RequestHandlerClass.timeout == 60
    monkeypatch.setattr(door.RequestHandlerClass, "timeout", 0.3)
    with socket.create_connection(door.server_address, timeout=20) as k:
        k.sendall(b"POST /verify HTTP/1.1\r\n")
        assert k.recv(100) == b""


# --- 3: a removed page that leads to the home page is gone
@pytest.mark.parametrize("kind", ["page", "site"])
@pytest.mark.parametrize("to", ["https://a.example/", "https://other.example/"])
def test_a_removed_page_that_now_leads_elsewhere_is_gone(x, kind, to):
    x.register_document("D", "t", TEXT)
    up, html = [True], {"content-type": "text/html"}

    def web(url, headers):
        if url.endswith("robots.txt") or "sitemap" in url:
            return webwatch.Reply(404)
        if url.endswith("/leak"):
            return webwatch.Reply(200, f"<html><p>{TEXT}</p></html>".encode(), html) if up[0] else webwatch.Reply(302, b"", {"location": to})
        return webwatch.Reply(200, b"<html>Welcome</html>", html)
    w = webwatch.add(x, {"kind": kind, "address": "https://a.example/leak", "terms_checked": True})

    def visit():
        return webwatch.visit(x, w, webwatch.Visitor(web, gap=0, sleep=lambda s: None))
    assert visit()["found"] == 1
    up[0] = False
    assert visit()["gone"] == 1 and visit()["gone"] == 0        # said once
    up[0] = True
    assert visit()["found"] == 1                                # and back again


# --- 4: ECDAT
def names(src, rel):
    return {(f.algorithm, f.line) for f in ecdat_scan.scan_source(src, rel)}


def test_a_quotation_mark_as_a_character_hides_no_call():
    src = "char a = '\"';\nMD5(d, n, out);\nchar b = '\"', e = '\\'';\n"
    assert ("MD5", 2) in names(src, "x.c")
    assert not names("char a = '\"';\n// MD5(d, n, out)\n/* MD5(d) */ char *s = \"MD5(d)\";\n", "x.c")


def test_a_source_file_that_is_too_large_is_named(tmp_path, capsys):
    (tmp_path / "big.c").write_bytes(b"MD5(d, n, out);\n" + b" " * ecdat_scan.MAX_BYTES)
    skipped = []
    assert ecdat_scan.scan(tmp_path, skipped) == [] and skipped == ["big.c"]
    ecdat_main([str(tmp_path), "--out", str(tmp_path / "out.json")])
    assert "not read, too large: big.c" in capsys.readouterr().err


# --- 5: a witness round with a new copy to draw and a new file to compare
def test_a_witness_draws_and_compares_in_one_round(personal_c):  # noqa: F811
    c = personal_c
    personal.switch_on(c, "PLAN", list(range(40)), [])
    personal.compare(c, None, "PLAN", give(c, c.people[0]), "x")
    who = c.people[1]
    personal.ask(c, who.id, "PLAN", key_id(who.sign.alg, who.sign.public_key()).hex())
    assert turn(c) >= 2


# --- 6: rows that were written into the database by hand
def test_mail_follows_no_address_that_was_changed_by_hand(x):
    a, b, m = (x.create_account(n) for n in ("Ann", "Ben", "Mal"))
    x.db.q("UPDATE mailboxes SET address='zz' WHERE account_id=?", (b,))
    x.db.q("UPDATE mailboxes SET address='ben' WHERE account_id=?", (m,))
    for go in (lambda: mail.send(x, a, ["ben"], "s", "for Ben only", []), lambda: mail.keys_of(x, ["ben"])):
        with pytest.raises(ValueError, match="nobody here"):
            go()


def test_a_hand_in_link_that_was_added_by_hand_does_not_work(x):
    x.db.q("INSERT INTO hand_in_links(name, secret_hash, created_at) VALUES ('evil', ?, 1)", (_token_hash("s"),))
    assert handin._link(x, "s") is None
    assert handin._link(x, handin.add(x, "real", None)["address"].split("#")[1])[1] == "real"


# --- 7: a message that Google refuses for now
def connected(x, monkeypatch, answers):
    asked, a = [], x.create_account("Ann")

    def web(method, url, headers, body=None, limit=0):
        if "/token" in url:
            return 200, b'{"access_token":"x"}'
        if "messages?" in url:
            return 200, b'{"messages":[{"id":"m1"}]}'
        asked.append(url)
        return answers(len(asked))
    x.google, x.google_web = ("a", "b"), web
    monkeypatch.setattr(x, "notice_ok", lambda *z: True)
    x._tx(lambda: x.records.put("connections", id="c1", account_id=a, kind="google", address="ann@example.org", parts="mail",
                                secret=_seal(x.master_key, b"r", b"leaktrace/connection/c1"), state="{}", added_at=1))
    return asked


def test_a_message_that_is_refused_is_asked_for_again_but_not_for_ever(dbpath, monkeypatch):  # noqa: F811
    x = server(dbpath, accounts=["mail"], work_domains="example.org")
    asked = connected(x, monkeypatch, lambda n: (403, b"no"))
    for _ in range(connect.TRIES + 3):
        connect.look(x, "c1")
        x.clock.now += connect.EVERY
    assert len(asked) == connect.TRIES
    assert x.db.q("SELECT todo FROM connected_items") == [(0,)]


# --- 8: the subject of a message
def test_a_subject_with_protected_text_is_stopped_like_a_message(x):
    a, b = x.create_account("Ann"), x.create_account("Ben", "finance")
    x.create_account("Eve", "sales")
    x.register_document("D", "t", TEXT, roles=["finance"])
    with pytest.raises(PermissionError, match="The subject contains a protected document"):
        mail.send(x, a, ["eve"], TEXT[:190], "hi", [])
    n = mail.send(x, a, ["ben"], TEXT[:190], "hi", [("a.txt", b"nothing")])
    got = mail.read(x, b, n)
    assert got["text"] == "hi" and [f["name"] for f in got["files"]] == ["a.txt"]


# --- 9: a copy in the queue that cannot be decrypted
def test_one_damaged_copy_does_not_hold_up_the_ones_after_it(x):
    x.console_url = "http://127.0.0.1:1"
    s = handin.add(x, "l", None)["address"].split("#")[1]
    for t in ("one", "two"):
        handin.take(x, s, lambda: {"text": t})
    first, = x.db.q("SELECT MIN(id) FROM hand_in_waiting")[0]
    x.db.q("UPDATE hand_in_waiting SET sealed=? WHERE id=?", (b"0" * 60, first))
    assert handin.work(x) == 1
    assert x.db.q("SELECT id FROM hand_in_waiting") == [(first,)]         # kept, so that it is not lost unseen
    handin.take(x, s, lambda: {"text": "three"})
    assert handin.work(x) == 1


# --- 10: a zip with one damaged file
def test_the_files_after_a_damaged_one_in_a_zip_are_read():
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("a.txt", "A" * 50)
        z.writestr("b.txt", "SECRET")
    b = bytearray(f.getvalue())
    b[b.index(b"AAAA")] = 66
    got = inside(bytes(b))
    assert b"SECRET" in got and any(isinstance(p, Unreadable) and "damaged file" in str(p) for p in got)


# --- 11: two servers on one database
def test_two_servers_on_one_database_agree(x, dbpath):  # noqa: F811
    y = server(dbpath, x.clock)
    x.create_account("Ann")
    assert y.verify_log()
    x.head()
    y.create_account("Ben")
    y.head()
    assert x.head().tree_size == y.head().tree_size == y.log.size
    assert x.verify_log() and y.verify_log()


# --- 12: a person who was erased
def test_an_erased_person_gets_nothing_new(x):
    a = x.create_account("Ann")
    x.register_document("D", "t", TEXT)
    x.erase_account(a, now=True)
    for go in (lambda: x.issue_user_token(a), lambda: x.enrol_device(a, "laptop"), lambda: x.set_account_role(a, "finance"),
               lambda: x.record_release("D", a, "s")):
        with pytest.raises(CentralError, match="erased"):
            go()


# --- 13: one person, one number
def test_a_share_with_01_is_a_share_with_1(x):
    a = x.create_account("Ann")
    x.register_document("D", "t", TEXT)
    assert sharing.refusal(x, a, "D")
    sharing.share(x, "D", "person", f"0{a}")
    assert not sharing.refusal(x, a, "D")
    sharing.unshare(x, "D", "person", f"00{a}")
    assert sharing.refusal(x, a, "D")


# ==== second round, 26 Dec 2026: command line, window, browser pages ====
class Stop(Exception):
    pass


def rounds(n):
    left = [n]

    def wait(_):
        left[0] -= 1
        if not left[0]:
            raise Stop
    return wait


@pytest.fixture
def witness(door, tmp_path, monkeypatch):
    monkeypatch.setenv("LEAKTRACE_ADMIN_TOKEN", "t" * 20)
    return lambda n: cli._keep_signing(argparse.Namespace(server=f"http://127.0.0.1:{door.server_address[1]}", keys=str(tmp_path / "w"), name="w1",
                                                          register=True, every=5, share="", compare=[]), rounds(n))


@pytest.mark.parametrize("trouble", [KeyError("x"), http.client.IncompleteRead(b"")])
def test_a_witness_goes_on_signing_whatever_the_server_sends_for_its_other_tasks(x, witness, monkeypatch, capsys, trouble):
    def bad(*a):
        x.create_account(f"P{x.log.size}")          # so that there is something new to sign
        raise trouble
    monkeypatch.setattr(personal, "witness_turn", bad)
    with pytest.raises(Stop):
        witness(3)
    assert x.db.q("SELECT COUNT(*) FROM cosignatures")[0][0] == 3 and "nothing drawn" in capsys.readouterr().err


def test_a_witness_that_starts_again_with_register_is_known_already(x, witness):
    for _ in range(2):
        with pytest.raises(Stop):
            witness(1)
    assert x.db.q("SELECT COUNT(*) FROM witnesses") == [(1,)]


def taken():
    s = socket.socket()
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):      # Windows lets two programs share a port otherwise
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(("127.0.0.1", 0))
    s.listen()
    return s, s.getsockname()[1]


def answers(text):
    s, port = taken()

    def go():
        k, _ = s.accept()
        k.recv(2000)
        k.sendall(text)
        k.close()
    threading.Thread(target=go, daemon=True).start()
    return f"http://127.0.0.1:{port}/"


def test_the_command_line_says_what_is_wrong_without_a_traceback(tmp_path, capsys):
    s, port = taken()
    s.close()
    assert cli.main(["trust", "--server", f"http://127.0.0.1:{port}", "--out", str(tmp_path / "t.json")]) == 1
    assert cli.main(["verify", "--trust", str(tmp_path / "missing.json"), "--k", "1"]) == 1
    (tmp_path / "bad.json").write_text("{")
    assert cli.main(["verify", "--trust", str(tmp_path / "bad.json"), "--k", "1"]) == 1
    assert capsys.readouterr().err.count("NOT DONE") == 3


def test_start_names_a_port_that_another_program_has(tmp_path, monkeypatch):
    s, port = taken()
    monkeypatch.setattr(cli, "_runs", lambda url: False)
    with pytest.raises(SystemExit, match=f"port {port} cannot be used"):
        cli.main(["start", "--home", str(tmp_path), "--port", str(port), "--no-browser", "--no-devices"])
    s.close()


def test_a_program_that_is_no_web_server_is_not_taken_for_leaktrace():
    assert cli._runs(answers(b"hello\r\n")) is False


def test_an_update_that_is_cut_off_is_asked_for_again_later(tmp_path):
    relay = update.Relay(tmp_path, {"source": answers(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nhalf"), "version": "1"})
    assert relay.look() is None and "cut off" in relay.why


@pytest.mark.parametrize("trouble,says", [(SystemExit("the key is damaged"), "the key is damaged"), (KeyError("x"), "This did not work: KeyError('x')")])
def test_the_window_shows_every_kind_of_trouble(trouble, says):
    window = types.SimpleNamespace(root=types.SimpleNamespace(config=lambda **k: None), done=queue.Queue())

    def job():
        raise trouble
    device_app.Window.work(window, job, "then")
    assert window.done.get(timeout=5) == ("then", (None, says))


def test_a_token_goes_over_plain_http_to_this_computer_only():
    for url in ("http://127.0.0.1.example.invalid", "http://127.0.0.1@example.invalid", "http://example.invalid"):
        with pytest.raises(SystemExit, match="must be https"):
            _http(url, "secret", "GET", "/")


WEB = Path(cli.__file__).with_name("web")
PAGE = """
const things = {}, thing = () => ({dataset: {}, classList: {add() {}, remove() {}, toggle() {}}, setAttribute() {}, removeAttribute(a) { delete this[a]; }, getAttribute(a) { return this[a]; },
  addEventListener(e, f) { (this.on ??= {})[e] = f; }, showModal() { this.open = true; }, close() { this.open = false; this.on.close(); }});
const $ = id => things[id] ??= thing(), addEventListener = () => {}, document = {addEventListener() {}, hasFocus: () => true, querySelector: () => null, hidden: false};
const said = [], say = t => said.push(t), showLog = () => {}, showFiles = () => {}, when = String;
"""


def node(code):
    out = subprocess.run([shutil.which("node"), "-"], input=PAGE + code, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr[-800:]
    return json.loads(out.stdout)


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_a_late_page_is_not_shown_under_another_document_or_after_closing():
    got = node("""
const open = [], api = path => new Promise(done => open.push(() => done({png_b64: path.split("/")[2], page: 1, pages: 1, note: "", ends: null, log_index: 1})));
""" + (WEB / "viewer.js").read_text(encoding="utf-8") + """
(async () => {
  const a = lookAt({doc_id: "A", title: "A"}); $("viewer").close();
  const b = lookAt({doc_id: "B", title: "B"}); open[0](); await a; const early = $("vpage").src ?? null; open[1](); await b; const then = $("vpage").src;
  delete $("vpage").src; const c = showPage(1); $("viewer").close(); open[2](); await c;
  console.log(JSON.stringify([early, then, $("vpage").src ?? null, open.length]));
})();""")
    assert got == [None, "data:image/png;base64,B", None, 3]


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
@pytest.mark.parametrize("file,look,opens,view", [("keyrequests.js", "lookAgain", "openRequests", "requests"), ("personal.js", "personalLook", "openPersonal", "evidence")])
def test_a_page_that_waits_goes_on_after_one_failed_look(file, look, opens, view):
    source = (WEB / file).read_text(encoding="utf-8")
    body = source[source.index(f"function {look}()"):]
    body = body[:body.index("\n}") + 2]
    got = node(f"""
let looks = 0, requestsAgain = 0, personalAgain = 0, kind = "person"; const route = {{view: "{view}", q: {{tab: "personal"}}}}, clearTimeout = () => {{}}, setTimeout = f => {{ if (looks < 3) f(); }};
const {opens} = async () => {{ looks++; throw new Error("away"); }};
{body}
{look}(); setImmediate(() => setImmediate(() => console.log(JSON.stringify(looks))));""")
    assert got == 3


# ==== third round, 26 Dec 2026: research code and ECDAT's reader of compiled files ====
WORDS = "alpha beta gamma delta epsilon zeta eta theta "


def word_file(broken=None):
    """A Word file; ``broken``: the part whose packed bytes are damaged."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", f"<w:document><w:p><w:r><w:t>{WORDS * 20}</w:t></w:r></w:p></w:document>")
        z.writestr("word/media/a.bin", bytes(range(256)) * 40)
    data = bytearray(b.getvalue())
    if broken:
        at = zipfile.ZipFile(io.BytesIO(data)).getinfo(broken).header_offset + 30 + len(broken)
        data[at:at + 6] = bytes(x ^ 255 for x in data[at:at + 6])
    return bytes(data)


@pytest.mark.parametrize("part", ["word/document.xml", "word/media/a.bin"])
def test_a_damaged_word_file_is_refused_with_a_reason(part):
    assert lettermark.prepare(word_file(), 5)[0].positions == 5
    for make in (lambda d: lettermark.prepare(d, 5), wording.prepare):
        with pytest.raises(lettermark.MarkError):
            make(word_file(part))


def test_wordings_with_a_sharp_s_are_found_and_a_turkish_i_does_no_harm():
    [place] = wording.places(f"{WORDS}die Stra\u00dfe ist lang {WORDS}".encode(), [("Stra\u00dfe", "Gasse")])
    assert (place.here, place.other) == ("Stra\u00dfe", "Gasse")
    assert wording.places(f"{WORDS}\u0131n total {WORDS}".encode()) == []


def test_an_oversized_log_head_is_refused():
    assert witnesses.verify_tree_head(witnesses.SignedTreeHead(1, b"x" * 2000, 1, "ml-dsa-87", b"k", b"s"), b"k") is False


def test_a_renewal_chain_with_an_unknown_hash_is_refused():
    link = dataclasses.replace(renewal.origin(b"content", 1, "SHA-384"), hash_alg="MD5")
    assert renewal.verify_chain(b"content", [link], 2, {"MD5": 9}, {}, [], ()) == (False, "link 0: unknown algorithm")


def test_an_inventory_whose_components_have_no_reference_is_taken(x):
    cbom = copy.deepcopy(evidence.own_inventory())
    cbom["components"].append({"type": "library", "name": "zlib"})
    del next(c for c in cbom["components"] if c["name"] == "AES-GCM")["bom-ref"]
    got = evidence.configure(x, {}, cbom, otherwise="2040-01-01")
    assert next(a for a in got["algorithms"] if a["name"] == "AES-GCM")["date"] == "2040-01-01"
    assert "AES-GCM" in {a["name"] for a in workspaces.crypto(x, 1)["algorithms"]}


def library(*members):
    return b"!<arch>\n" + b"".join(n.ljust(48) + s.ljust(10) + b"`\n" + d for n, s, d in members)


PROGRAM = b"MZ" + b"\0" * 200 + b"expand 32-byte k"


def test_ecdat_ends_with_programs_that_lead_to_themselves():
    assert list(binary.scan_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I5I", 1, 7, 3, 0, 100, 0) + bytes(100))) == []
    assert list(binary.scan_bytes(library((b"a.o/", b"-60", b"")))) == []


def test_ecdat_reads_a_windows_library_past_its_lists_of_names():
    got = list(binary.scan_bytes(library((b"/<ECSYMBOLS>/", b"4", b"abcd"), (b"a.o/", str(len(PROGRAM)).encode(), PROGRAM))))
    assert [(p, h.algorithm) for p, h in got] == [("a.o", "ChaCha20")]


def test_ecdat_names_the_signature_of_a_post_quantum_certificate():
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.hazmat.primitives.serialization import Encoding
    key, name, day = mldsa.MLDSA87PrivateKey.generate(), x509.Name([]), datetime.datetime(2026, 1, 1)
    made = x509.CertificateBuilder(name, name, key.public_key(), 5, day, day.replace(year=2030)).sign(key, None)
    assert {h.algorithm for _, h in binary.scan_bytes(made.public_bytes(Encoding.PEM))} == {"ML-DSA-87"}


# --- fourth round ---
def picture(made, kind="PNG", **more) -> bytes:
    f = io.BytesIO()
    made.save(f, kind, **more)
    return f.getvalue()


def test_a_picture_without_background_is_shown_on_white():
    pytest.importorskip("pypdfium2")
    from PIL import Image
    made = Image.new("RGBA", (400, 200), (0, 0, 0, 0))
    made.paste((0, 0, 0, 255), (0, 0, 100, 200))
    shown = viewer.draw(picture(made), "plan.png", 1)[0]
    assert (shown.getpixel((50, 300)), shown.getpixel((1000, 300))) == ((0, 0, 0), (255, 255, 255))


def test_a_photo_taken_upright_is_shown_upright():
    pytest.importorskip("pypdfium2")
    from PIL import Image
    how = Image.Exif()
    how[0x112] = 6                  # turn it to the right to see it as it was taken
    shown = viewer.draw(picture(Image.new("RGB", (400, 200), "red"), "JPEG", exif=how), "photo.jpg", 1)[0]
    assert shown.height == 2 * shown.width


def test_a_damaged_page_of_a_pdf_is_no_fault_of_the_server():
    pytest.importorskip("pypdfium2")
    pdf = (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[9 0 R]/Count 1>>endobj\ntrailer<</Root 1 0 R>>")
    with pytest.raises(viewer.CannotShow, match="page of the PDF is damaged"):
        viewer.draw(pdf, "plan.pdf", 1)


@pytest.mark.parametrize("rtf, text", [
    (rb"{\rtf1\ansi\ansicpg1251 \'cf\'f0\'e8\'e2\'e5\'f2}", "\u041f\u0440\u0438\u0432\u0435\u0442"),
    (b"{\\rtf1\\ansi\\ansicpg932 \\'93\\'fa\r\n\\'96{\\b }}", "\u65e5"),                           # two bytes for each character, the last one cut off
    (rb"{\rtf1\ansi\ansicpg932\uc2 \u26085\'93\'fa end}", "\u65e5 end"),                                # what stands there for old readers is left out
    (rb"{\rtf1\ansi\ansicpg99999 caf\'e9}", "caf\u00e9")])
def test_an_rtf_file_is_read_in_its_own_code_page(rtf, text):
    assert text_of(rtf) == text


def test_binary_data_in_an_rtf_file_does_not_end_the_part_it_is_in():
    assert text_of(rb"{\rtf1 before{\pict\bin5 a}b{c} after}") == "before after"


def test_a_damaged_page_does_not_hide_the_rest_of_a_scan(monkeypatch):
    def read(page, size, left):
        if page == b"bad":
            raise ocr.NotRead("Tesseract could not read this picture")
        return page.decode()
    monkeypatch.setattr(ocr, "read", read)
    monkeypatch.setattr(ocr, "_pages", lambda data: ((p, (9, 9)) for p in data.split()))
    assert ocr.read_pdf(b"one bad three") == "one\nthree"
    with pytest.raises(ocr.NotRead, match="could not read this picture"):
        ocr.read_pdf(b"bad bad")


# ==== check of the whole project, 27 Dec 2026 ====
@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_older_cases_are_offered_at_once_and_no_case_vanishes_after_loading_them():
    page = Path(cli.__file__).with_name("console.html").read_text(encoding="utf-8")
    code = page[page.index("const CASES = "):page.index("// ---- in and out ----")]
    got = node("""
const any = () => new Proxy(function () {}, {get: (t, k) => t[k] ?? any(), set: (t, k, v) => { t[k] = v; return true; }, apply: () => any()});
const el = any, icon = any, pill = any, about = any, to = any, seg = any, group = () => "", link = () => "", word = String, kind = "soc", route = {q: {}}, held = {};
let cards = 0, count = "", offered = [], empty = ""; const plain = t => t.replace(/[^0-9a-z ]/gi, "");
things.alerts = {replaceChildren(...x) { cards = x.length; offered = []; empty = ""; }, append(x) { offered.push(...(x.row || [])); }};
const row = (...x) => ({row: x}), button = (text, press) => ({text: plain(text), press}), nothing = t => { empty = t; return {}; }, many = (n, one) => n + " " + one + "s";
const fill = (box, make) => make(), badge = () => {}, filters = () => {}, found = (box, t) => { count = plain(t); };
const cases = (from, to) => Array.from({length: to - from + 1}, (_, i) => ({log_index: from + i, kind: "access.denied", doc_id: "A", account_id: 1, name: "B", at: 1, status: "open", notes: []}));
const api = async path => path.includes("before=107") ? cases(1, 106) : cases(107, 2106), fetched = (name, path) => held[name] ??= api(path);
""" + code + """
(async () => {
  const now = () => [cards, count, offered.map(b => b.text), empty], seen = [];
  await openCases(); seen.push(now());
  await offered.find(b => b.text === "Load older cases").press(); seen.push(now());
  await openCases(); seen.push(now());
  console.log(JSON.stringify(seen));
})();""")
    first = [100, "2000 cases of the newest 2000", ["Show 100 more of 1900", "Load older cases"], ""]
    assert got == [first, [200, "2106 cases", ["Show 100 more of 1906"], ""], first]
