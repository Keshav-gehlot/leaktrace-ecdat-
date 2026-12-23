"""LeakTrace's own mail: addresses, sign-in, checked delivery, receipts, keeping times (mail.py)."""
import base64
import io
import json
import zipfile

import pytest
from test_central import DIST, LOGK, POLICY, dbpath, open_central  # noqa: F401 (dbpath is a fixture: SQLite and, if set up, PostgreSQL)
from test_leakwatch import synthetic_doc
from test_services import serve

from leaktrace import mail
from leaktrace.central import Central
from leaktrace.device import Device, safe_name

SECRET, OTHER = synthetic_doc(1), synthetic_doc(2)
GOOD = "correct horse battery staple"


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    c.asha, c.ben, c.eve = (c.create_account(n, r) for n, r in (("Asha Rao", "finance"), ("Ben", "finance"), ("Eve", "sales")))
    c.register_document("PLAN", "Secret plan", SECRET, roles=["finance"])
    return c


def kinds(c, account):
    return [e["kind"] for e in c.timeline(account)]


def http(url, token, method, path, body=None):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url + path, None if body is None else json.dumps(body).encode(), {"Authorization": f"Bearer {token}"}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


# --- addresses ---
def test_everybody_gets_an_address_from_their_name(c):
    again, script = c.create_account("ASHA  Rao!"), c.create_account("आशा")
    chosen = c.create_account("José Núñez", address="jose")
    book = mail.addresses(c)
    assert [book[i] for i in (c.asha, again, script, chosen)] == [
        f"{x}@leaktrace.internal" for x in ("asha.rao", "asha.rao2", "person", "jose")]
    assert mail.set_address(c, script, "asha.k@leaktrace.internal") == "asha.k@leaktrace.internal"
    for bad in ("asha.rao", "a b", "", ".x", "x" * 65, "asha@gmail.com", "ａsha"):
        with pytest.raises(ValueError):
            mail.set_address(c, script, bad)
    assert mail.set_domain(c, "@Example.Internal") == "example.internal"
    assert mail.addresses(c)[c.ben] == "ben@example.internal"
    for bad in ("localhost", "a..b", "x y.z", "-a.b"):
        with pytest.raises(ValueError):
            mail.set_domain(c, bad)
    assert c.verify_log()


def test_people_from_before_the_mail_get_an_address_at_the_next_start(dbpath):  # noqa: F811
    c = open_central(dbpath)
    a, gone = c.create_account("Asha Rao"), c.create_account("Ben")
    c.erase_account(gone)
    c.db.q("DELETE FROM mailboxes")
    c.db.conn.close()
    c = open_central(dbpath)
    assert mail.addresses(c) == {a: "asha.rao@leaktrace.internal"} and c.verify_log()
    size = c.log.size
    c.db.conn.close()
    assert open_central(dbpath).log.size == size


# --- signing in ---
def test_signing_in_with_address_and_password(c):
    for bad in ("short", "aaaaaaaaaaaaaaaaaaaa", "asha.rao asha.rao 1", "x" * 300):
        with pytest.raises(ValueError):
            mail.set_password(c, c.asha, bad)
    with pytest.raises(PermissionError):            # no password yet
        mail.login(c, "asha.rao", "")
    mail.set_password(c, c.asha, GOOD)
    assert GOOD not in str(c.db.q("SELECT * FROM mailboxes")) and GOOD not in str(c.timeline(c.asha))
    got = mail.login(c, "Asha.Rao@leaktrace.internal", GOOD)
    assert c.user_for_token(got["token"]) == c.asha and got["token"] not in str(c.db.q("SELECT * FROM logins"))
    with pytest.raises(PermissionError):            # whoever finds the browser open cannot take the address over
        mail.set_password(c, c.asha, GOOD + " new", "wrong", got["token"])
    other = mail.login(c, "asha.rao", GOOD)["token"]
    mail.set_password(c, c.asha, GOOD + " new", GOOD, got["token"])
    assert c.user_for_token(other) is None and c.user_for_token(got["token"]) == c.asha
    mail.logout(c, got["token"])
    assert c.user_for_token(got["token"]) is None
    late = mail.login(c, "asha.rao", GOOD + " new")["token"]
    c.clock.now += mail.SIGNED_IN
    assert c.user_for_token(late) is None
    last = mail.login(c, "asha.rao", GOOD + " new")["token"]
    c.revoke_user_tokens(c.asha)
    assert c.user_for_token(last) is None
    with pytest.raises(PermissionError):
        mail.login(c, "asha.rao", GOOD + " new")


def test_wrong_passwords_make_the_next_try_wait(c):
    mail.set_password(c, c.asha, GOOD)
    said = set()
    for who in ("asha.rao", "nobody"):              # the answers do not tell which addresses exist
        for _ in range(5):
            with pytest.raises(PermissionError) as e:
                mail.login(c, who, "wrong")
            said.add(str(e.value))
        with pytest.raises(PermissionError, match="too many wrong tries"):
            mail.login(c, who, GOOD)
    assert len(said) == 1
    c.clock.now += 61
    assert mail.login(c, "asha.rao", GOOD)["token"] and "asha.rao" not in c.tries


# --- sending and reading ---
def test_a_file_reaches_the_people_it_is_addressed_to_and_nobody_else(c):
    m = mail.send(c, c.asha, ["ben@leaktrace.internal", " BEN "], " Two\nlines ", "Hello Ben", [("../notes\u202efdp.exe", b"\x00\x01 data")])
    assert mail.unread(c, c.ben) == 1
    (seen,) = mail.box(c, c.ben)
    assert (seen["id"], seen["subject"], seen["unread"], seen["from"]) == (
        m, "Two lines", True, {"name": "Asha Rao", "address": "asha.rao@leaktrace.internal"}) and "text" not in seen
    got = mail.read(c, c.ben, m)
    assert got["text"] == "Hello Ben" and got["files"][0]["name"] == "notesfdp.exe" and got["files"][0]["protected"] is False
    assert mail.unread(c, c.ben) == 0 and base64.b64decode(mail.file(c, c.ben, None, m, 0)["content_b64"]) == b"\x00\x01 data"
    assert [x["id"] for x in mail.box(c, c.asha, "sent")] == [m] and mail.box(c, c.asha) == []
    for call in (lambda: mail.read(c, c.eve, m), lambda: mail.file(c, c.eve, None, m, 0), lambda: mail.delete(c, c.eve, m),
                 lambda: mail.file(c, c.ben, None, m, 1), lambda: mail.read(c, c.ben, m + 1)):
        with pytest.raises(ValueError, match="no such"):
            call()
    assert kinds(c, c.asha)[-1] == "mail.sent" and kinds(c, c.ben)[-2:] == ["mail.received", "mail.file_saved"] and c.verify_log()


def test_messages_are_encrypted_in_the_database(c):
    mail.send(c, c.asha, ["ben"], "Blue subject", "Green text", [("yellow.txt", b"red contents")])
    stored = b"".join(bytes(x) if isinstance(x, (bytes, memoryview)) else str(x).encode()
                      for t in ("mails", "mail_to", "mail_files", "events") for r in c.db.q(f"SELECT * FROM {t}") for x in r)
    assert not [x for x in (b"Blue subject", b"Green text", b"yellow.txt", b"red contents") if x in stored]


@pytest.mark.parametrize("how", ["file", "zip", "text"])
def test_a_protected_document_does_not_reach_somebody_who_may_not_open_it(c, how):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("a.txt", SECRET)
    files = {"file": [("fine.txt", b"nothing"), ("plan.txt", SECRET.encode())], "zip": [("plan.zip", z.getvalue())], "text": []}[how]
    told = []
    c.alert = lambda *a: told.append(a)
    with pytest.raises(PermissionError, match="Eve may not open") as e:
        mail.send(c, c.asha, ["ben", "eve"], "x", SECRET if how == "text" else "", files)
    assert "Ben" not in str(e.value) and "PLAN" not in str(e.value)
    assert mail.box(c, c.ben) == mail.box(c, c.eve) == mail.box(c, c.asha, "sent") == []        # all or nobody
    last = c.timeline(c.asha)[-1]
    assert (last["kind"], last["doc_id"], last["detail"]["to"]) == ("mail.blocked", "PLAN", [c.eve])
    assert [(k, d) for k, d, _ in told] == [("mail.blocked", "PLAN")]
    soc = c.create_account("Sam", "soc")
    assert [a["kind"] for a in c.soc_alerts(soc)] == ["mail.blocked"]


def test_saving_a_protected_file_gives_a_signed_receipt(c):
    m = mail.send(c, c.asha, ["ben"], "plan", "", [("plan.txt", SECRET.encode())])
    assert c.recipients("PLAN") == []               # Ben has a message, not yet the document
    got = mail.file(c, c.ben, None, m, 0)
    assert got["receipts"][0]["document_id"] == "PLAN" and c.recipients("PLAN") == [c.ben] and c.verify_log()
    c.set_account_role(c.ben, "sales")              # no longer allowed
    with pytest.raises(PermissionError, match="no longer"):
        mail.file(c, c.ben, None, m, 0)
    assert kinds(c, c.ben)[-1] == "access.denied"


def test_protected_text_in_a_message_is_received_when_it_is_read(c):
    m = mail.send(c, c.asha, ["ben"], "plan", SECRET, [])
    assert c.recipients("PLAN") == []
    mail.read(c, c.ben, m)
    mail.read(c, c.ben, m)
    assert kinds(c, c.ben).count("document.released") == 1 and c.recipients("PLAN") == [c.ben]


def test_a_file_that_cannot_be_read_says_so(c):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("a.txt", "x")
    raw = bytearray(z.getvalue())
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):        # the flag for "needs a password"
        raw[raw.index(sig) + at] |= 1
    m = mail.send(c, c.asha, ["ben"], "locked", "", [("locked.zip", bytes(raw)), ("fine.txt", OTHER.encode())])
    locked, fine = mail.read(c, c.ben, m)["files"]
    assert "password" in locked["note"] and fine["note"] == ""


@pytest.mark.parametrize("args, why", [
    (([], "s", "t", []), "1 to 50"), ((["zoe"], "s", "t", []), "nobody here"), ((["ben@gmail.com"], "s", "t", []), "stays inside"),
    ((["ben"], "s", " ", []), "write something"), ((["ben"], "s", "t" * 100_001, []), "at most"),
    ((["ben"], "s", "t", [("f", b"")] * 21), "at most")])
def test_a_message_that_cannot_be_sent_is_refused_with_the_reason(c, args, why):
    size = c.log.size
    with pytest.raises(ValueError, match=why):
        mail.send(c, c.asha, *args)
    assert c.log.size == size and mail.box(c, c.ben) == []


def test_a_sender_cannot_fill_the_server(c, monkeypatch):
    monkeypatch.setattr(mail, "QUOTA", 10)
    m = mail.send(c, c.asha, ["ben"], "", "", [("a", b"123456")])
    with pytest.raises(ValueError, match="space"):
        mail.send(c, c.asha, ["ben"], "", "", [("a", b"12345")])
    mail.delete(c, c.asha, m)
    mail.delete(c, c.ben, m)
    assert mail.send(c, c.asha, ["ben"], "", "", [("a", b"1234567890")])


# --- deleting, keeping times, erasure ---
def left(c):
    return [c.db.q(f"SELECT COUNT(*) FROM {t}")[0][0] for t in ("mails", "mail_to", "mail_files")]


def test_a_deleted_message_is_gone_when_nobody_has_it_any_more(c):
    m = mail.send(c, c.asha, ["ben", "eve"], "s", "t", [("f", b"data")])
    mail.delete(c, c.asha, m)
    mail.delete(c, c.eve, m)
    assert mail.box(c, c.asha, "sent") == mail.box(c, c.eve) == [] and mail.read(c, c.ben, m)["text"] == "t"
    mail.delete(c, c.ben, m)
    assert left(c) == [0, 0, 0] and c.verify_log()


def test_messages_go_when_their_keeping_time_is_over(c):
    mail.send(c, c.asha, ["ben"], "old", "t", [("f", b"data")])
    c.clock.now += 86400 * 200
    new = mail.send(c, c.asha, ["ben"], "new", "t", [])
    assert mail.read(c, c.ben, new)["deleted_on"] == int(c.clock.now) + 86400 * c.policy()["keep_days"]
    c.clock.now += 86400 * (c.policy()["keep_days"] - 200)
    c.purge()
    assert [m["subject"] for m in mail.box(c, c.ben)] == ["new"] and left(c) == [1, 1, 0] and c.verify_log()


@pytest.mark.parametrize("now", [False, True])
def test_erasing_a_person_takes_their_mailbox_along(c, now):
    mail.set_password(c, c.asha, GOOD)
    token = mail.login(c, "asha.rao", GOOD)["token"]
    mail.send(c, c.ben, ["asha.rao"], "to her", "t", [])
    sent = mail.send(c, c.asha, ["ben"], "from her", "t", [])
    with pytest.raises(PermissionError):
        mail.send(c, c.ben, ["eve"], "", SECRET, [])
    c.set_account_role(c.asha, "sales")
    with pytest.raises(PermissionError):
        mail.send(c, c.ben, ["asha.rao"], "", SECRET, [])
    c.erase_account(c.asha, now)
    assert c.user_for_token(token) is None and "asha" not in str(c.db.q("SELECT detail FROM events WHERE erased=0")).lower()
    assert c.asha not in mail.addresses(c) and mail.box(c, c.asha) == []
    assert [m["subject"] for m in mail.box(c, c.ben, "sent")] == ["to her"]
    if now:
        assert mail.box(c, c.ben) == [] and [e["detail"]["to"] for e in c.timeline(c.ben) if e["kind"] == "mail.blocked"] == [[c.eve]]
    else:
        assert mail.read(c, c.ben, sent)["from"] == {"name": f"erased {c.asha}", "address": ""}
    assert c.verify_log()


def test_a_person_gets_their_mail_with_their_data(c):
    m = mail.send(c, c.asha, ["ben"], "s", "my words", [("f.txt", b"data")])
    for who in (c.asha, c.ben):
        got = c.my_data(who)["mail"]
        assert got["address"] and [(x["id"], x["text"], x["files"][0]["name"]) for x in got["messages"]] == [(m, "my words", "f.txt")]
    assert c.my_data(c.eve)["mail"]["messages"] == []


# --- over HTTP ---
def test_mail_over_http_for_people_and_devices_but_not_the_administrator(c, tmp_path):
    c.clock = __import__("time").time
    asha = c.issue_user_token(c.asha)
    _, ben = c.enrol_device(c.ben, "laptop")
    with serve(c) as url:
        assert http(url, asha, "GET", "/mail")[1]["needs_notice"]
        for account, device in ((c.asha, None), (c.ben, 1)):
            c.answer_notice(account, device, c.notice(account, device)["version"], "agreed")
        assert http(url, asha, "POST", "/me/password", {"new": GOOD}) == (200, {"saved": True})
        status, got = http(url, "", "POST", "/login", {"address": "asha.rao", "password": GOOD})
        assert status == 200 and http(url, "", "POST", "/login", {"address": "asha.rao", "password": "no"})[0] == 403
        asha = got["token"]
        assert [p["address"] for p in http(url, asha, "GET", "/mail/people")[1]["people"]] == [
            f"{x}@leaktrace.internal" for x in ("asha.rao", "ben", "eve")]
        f = {"name": "plan.txt", "content_b64": base64.b64encode(SECRET.encode()).decode()}
        assert http(url, asha, "POST", "/mail", {"to": ["eve"], "files": [f]})[0] == 403
        assert http(url, asha, "POST", "/mail", {"to": ["ben"], "files": [{"name": "x", "content_b64": "%%"}]})[0] == 400
        status, sent = http(url, asha, "POST", "/mail", {"to": ["ben"], "subject": "plan", "text": "see file", "files": [f]})
        assert status == 200
        dev = Device(tmp_path / "ben")
        dev.cfg = {"urls": [url], "token": ben, "key": "", "id": ""}
        assert dev.mail()["unread"] == 1 and dev.read_mail(sent["id"])["text"] == "see file" and dev.people()
        assert dev.mail_file(sent["id"], 0) == ("plan.txt", SECRET.encode()) and c.recipients("PLAN") == [c.ben]
        reply = tmp_path / "answer.txt"
        reply.write_text("thanks")
        back = dev.send_mail(["asha.rao"], "Re: plan", "", [(reply.name, reply)])
        assert http(url, asha, "GET", f"/mail/{back}/files/0")[1]["content_b64"] == base64.b64encode(b"thanks").decode()
        dev.delete_mail(sent["id"])
        assert dev.mail()["messages"] == [] and [m["id"] for m in dev.mail("sent")["messages"]] == [back]
        from test_central import ADMIN
        assert {http(url, ADMIN, "GET", p)[0] for p in ("/mail", f"/mail/{back}", f"/mail/{back}/files/0")} <= {401, 404}
        assert http(url, ben, "POST", "/me/password", {"new": GOOD + "!"})[0] == 401     # a device cannot change the password
        assert http(url, asha, "POST", "/logout", {}) == (200, {"signed_out": True}) and http(url, asha, "GET", "/mail")[0] == 401


def test_the_administrator_gives_and_changes_addresses(c):
    from test_central import ADMIN
    with serve(c) as url:
        made = http(url, ADMIN, "POST", "/accounts", {"name": "Dev", "role": "", "address": "dev.k"})[1]["account_id"]
        assert http(url, ADMIN, "POST", "/accounts", {"name": "Dev 2", "address": "dev.k"})[0] == 400
        assert http(url, ADMIN, "POST", f"/accounts/{made}/address", {"address": "dev"})[1] == {"address": "dev@leaktrace.internal"}
        assert http(url, ADMIN, "POST", "/mail-domain", {"domain": "acme.internal"})[1] == http(url, ADMIN, "GET", "/mail-domain")[1]
        assert {a["name"]: a["address"] for a in http(url, ADMIN, "GET", "/accounts")[1]}["Dev"] == "dev@acme.internal"
        assert http(url, "no", "POST", "/mail-domain", {"domain": "x.y"})[0] == 401


@pytest.mark.parametrize("given, safe", [
    ("report.pdf", "report.pdf"), ("../../etc/passwd", "passwd"), ("C:\\x\\a.doc", "a.doc"), ("a\u202egnp.exe", "agnp.exe"), ("CON.txt", "_CON.txt"),
    ("com1", "_com1"), ("  .. ", "file"), ("", "file"), ("a:b*?.txt", "ab.txt"), ("आशा.docx", "आशा.docx"), ("line\nbreak.txt", "linebreak.txt")])
def test_file_names_from_others_are_made_safe(given, safe):
    assert safe_name(given) == safe


def test_a_long_file_name_keeps_its_ending():
    got = safe_name("न" * 300 + ".docx")
    assert got.endswith(".docx") and len(got.encode()) <= 200


def test_mail_from_the_command_line(c, tmp_path, monkeypatch, capsys):
    from leaktrace.cli import main
    c.clock = __import__("time").time
    tokens = {}
    for a in (c.asha, c.ben):
        tokens[a] = c.issue_user_token(a)
        c.answer_notice(a, None, c.notice(a)["version"], "agreed")
    f = tmp_path / "plan.txt"
    f.write_text(SECRET)
    with serve(c) as url:
        def run(who, *args):
            monkeypatch.setenv("LEAKTRACE_TOKEN", tokens[who])
            code = main(["mail", "--server", url, *args])
            return code, capsys.readouterr().out
        assert "eve@leaktrace.internal\tEve" in run(c.asha, "--people")[1]
        assert run(c.asha, "--to", "eve", "--file", str(f))[0] == 1
        sent = run(c.asha, "--to", "ben", "--subject", "Plan", "--text", "see file", "--file", str(f))[1].split()[-1]
        assert f"{sent}\tNEW " in run(c.ben)[1] and "Plan\t1 file" in run(c.asha, "--sent")[1]
        for i in range(2):          # saving twice does not replace the first copy
            out = run(c.ben, "--read", sent, "--save", str(tmp_path / "in"))[1]
        assert "see file" in out and "holds a protected document" in out
        assert sorted(p.name for p in (tmp_path / "in").iterdir()) == ["1-plan.txt", "plan.txt"]
        assert (tmp_path / "in/plan.txt").read_text() == SECRET and c.recipients("PLAN") == [c.ben]
        run(c.ben, "--delete", sent)
        assert sent not in run(c.ben)[1]


def test_a_broken_connection_does_not_send_twice(c, tmp_path):
    c.clock = __import__("time").time
    _, token = c.enrol_device(c.ben, "laptop")
    c.answer_notice(c.ben, 1, c.notice(c.ben, 1)["version"], "agreed")
    with serve(c) as url:
        dev = Device(tmp_path / "ben")
        dev.cfg = {"urls": [url, url.replace("127.0.0.1", "localhost")], "token": token, "key": "", "id": ""}
        import leaktrace.device as d
        real, tried = d.request, []

        def request(u, cfg, method, path, body=None, timeout=20, into=None):
            out = real(u, cfg, method, path, body, timeout, into)
            if method == "POST":
                tried.append(u)
                raise OSError("reset")          # the server has it, but the answer is lost
            return out
        d.request = request
        try:
            with pytest.raises(OSError, match="Look under Sent"):
                dev.send_mail(["asha.rao"], "once", "text", [])
        finally:
            d.request = real
    assert len(tried) == 1 and [m["subject"] for m in mail.box(c, c.asha)] == ["once"]
