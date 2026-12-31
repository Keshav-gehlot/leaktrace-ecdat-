"""Optional services outside the server: hosted PostgreSQL, alert mails, pin stores, and the 3D view of the log."""
import contextlib
import json
import os
import re
import shutil
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import pytest
from test_central import ADMIN, PG, POLICY, _pg_db, call, open_central
from test_leakwatch import synthetic_doc

from leaktrace import alerts, central, cli, pins
from leaktrace.central import Central, DatabaseGone, central_from_folder, db_name, make_server

MONGO = os.environ.get("LEAKTRACE_TEST_MONGO")      # e.g. mongodb://127.0.0.1:27017


class FakeD1:
    """Answers like Cloudflare's D1 query address; D1 runs SQLite, so the statements run in SQLite here."""

    def __init__(self):
        self.db, self.seen, self.down = sqlite3.connect(":memory:", isolation_level=None), [], False

    def __call__(self, url, body, headers):
        self.seen.append((url, headers))
        if self.down:
            raise urllib.error.HTTPError(url, 401, "no", None, None)
        b = json.loads(body)
        cur = self.db.execute(b["sql"], b["params"])
        cols = [c[0] for c in cur.description or ()]
        return json.dumps({"success": True, "errors": [], "result": [
            {"success": True, "results": [dict(zip(cols, r)) for r in cur.fetchall()]}]}).encode()


@contextlib.contextmanager
def serve(central):
    srv = make_server(central, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def d1(fake):
    return pins.CloudflareD1("0123abcd/11111111-2222-3333-4444-555555555555", "cf-secret-token", post=fake)


def with_release(path, store, person="Alice"):
    c = open_central(path)
    c.clock = time.time         # the store writes its own time, so the server's must be real
    a = c.create_account(person)
    c.register_document("DOC-A", "t", synthetic_doc(1))
    r = c.record_release("DOC-A", a, "s-1")
    c.stores = [store]
    return c, r


def line(c, r):
    return [x for x in c.verify_receipt(r, 1) if "outside this server" in x["check"]]


# --- pins outside the server ---
def test_a_receipt_says_since_when_an_outside_store_holds_it(tmp_path):
    fake = FakeD1()
    c, r = with_release(tmp_path / "lt.db", d1(fake))
    assert [x["ok"] for x in line(c, r)] == [False]                 # nothing held yet
    pins.exchange(c)
    (check,) = line(c, r)
    assert check["ok"] and "held by Cloudflare D1 outside this server since" in check["check"]
    later = c.record_release("DOC-A", 1, "s-2")
    assert not line(c, later)[0]["ok"]                              # signed after the last pin
    pins.exchange(c)
    pins.exchange(c)                                                # an unchanged log adds no pin
    assert line(c, later)[0]["ok"]
    (rep,) = pins.report(c)
    assert (rep["store"], rep["pins"], rep["fits"], rep["trouble"]) == ("Cloudflare D1", 2, True, "")
    assert line(open_central(tmp_path / "lt.db"), r) == []          # no store set up: no line about one


def test_only_hashes_go_to_the_store_and_it_keeps_them(tmp_path):
    fake = FakeD1()
    c, _ = with_release(tmp_path / "lt.db", d1(fake))
    pins.exchange(c)
    ((log, length, value, _),) = fake.db.execute("SELECT * FROM pins").fetchall()
    assert log == c.head().key_id.hex() and length == 1 and len(value) == 96
    assert all(h == {"Authorization": "Bearer cf-secret-token"} for _, h in fake.seen)
    for sql in ("DELETE FROM pins", "UPDATE pins SET value = 'x'"):
        with pytest.raises(sqlite3.IntegrityError, match="never"):
            fake.db.execute(sql)


def test_a_rewritten_or_rolled_back_log_no_longer_fits(tmp_path):
    fake = FakeD1()
    c, r = with_release(tmp_path / "lt.db", d1(fake))
    pins.exchange(c)
    shutil.copy(tmp_path / "lt.db", tmp_path / "backup.db")
    c.record_release("DOC-A", 1, "s-2")
    pins.exchange(c)
    old = open_central(tmp_path / "backup.db")                      # an old copy put back
    old.stores = c.stores
    old.pins = c.pins
    assert pins.report(old)[0]["fits"] is False
    other, r2 = with_release(tmp_path / "other.db", c.stores[0], "Mallory")      # same keys, another history
    pins.exchange(other)
    assert pins.report(other)[0]["fits"] is False
    assert not line(other, r2)[0]["ok"]
    assert pins.report(c)[0]["fits"] is True


def test_a_store_that_is_down_is_reported_without_its_password(tmp_path, capsys):
    fake = FakeD1()
    c, r = with_release(tmp_path / "lt.db", d1(fake))
    pins.exchange(c)
    fake.down = True
    pins.exchange(c)
    assert pins.report(c)[0]["trouble"] == "HTTPError 401" and line(c, r)[0]["ok"]       # what it held is still known
    err = capsys.readouterr().err
    assert "Cloudflare D1 could not be reached" in err and "secret" not in err and "0123abcd" not in err


def test_stores_come_from_the_environment_and_half_a_setting_is_refused():
    assert pins.from_env({}) == []
    both = pins.from_env({"LEAKTRACE_CLOUDFLARE_D1": "abc/1-2", "LEAKTRACE_CLOUDFLARE_TOKEN": "t", "LEAKTRACE_MONGODB": "mongodb+srv://h/"})
    assert [s.name for s in both] == ["Cloudflare D1", "MongoDB"]
    for env in ({"LEAKTRACE_CLOUDFLARE_D1": "abc/1-2"}, {"LEAKTRACE_CLOUDFLARE_D1": "abc", "LEAKTRACE_CLOUDFLARE_TOKEN": "t"},
                {"LEAKTRACE_CLOUDFLARE_D1": "a/../b/1", "LEAKTRACE_CLOUDFLARE_TOKEN": "t"}, {"LEAKTRACE_MONGODB": "https://h/"}):
        with pytest.raises(ValueError):
            pins.from_env(env)


@pytest.mark.skipif(not MONGO, reason="needs LEAKTRACE_TEST_MONGO")
def test_pins_in_a_real_mongodb(tmp_path):
    from pymongo import MongoClient
    MongoClient(MONGO).drop_database("leaktrace")
    c, r = with_release(tmp_path / "lt.db", pins.MongoDB(MONGO))
    pins.exchange(c)
    first = list(c.pins["MongoDB"])
    pins.exchange(c)
    assert c.pins["MongoDB"] == first and len(first) == 1           # the first value and time stay
    assert abs(first[0].held_since - c.clock()) < 120 and line(c, r)[0]["ok"]
    other, _ = with_release(tmp_path / "other.db", c.stores[0], "Mallory")
    pins.exchange(other)
    assert pins.report(other)[0]["fits"] is False and other.pins["MongoDB"] == first


# --- alert mails ---
def test_an_alert_mail_names_the_document_and_nobody(capsys):
    sent, failing = [], [True]

    def post(url, body, headers):
        sent.append((url, json.loads(body), headers))
        if failing.pop() if failing else False:
            raise OSError("cut off")
    send = alerts.mail("re_secret", "soc@example.org, lead@example.org", post=post, wait=0)
    send("finding.device", "DOC-A", 7)
    send.waiting.join()
    assert len(sent) == 2 and sent[0] == sent[1]                    # the retry carries the same key: no second mail
    url, body, headers = sent[0]
    assert url == "https://api.resend.com/emails" and headers["Authorization"] == "Bearer re_secret" and headers["Idempotency-Key"]
    assert body["to"] == ["soc@example.org", "lead@example.org"] and "DOC-A" in body["text"] and "not proof" in body["text"]
    assert set(body) == {"from", "to", "subject", "text"}
    send("finding.device", "DOC-A", 8)
    send.waiting.join()
    assert sent[2][2]["Idempotency-Key"] != headers["Idempotency-Key"]


def test_a_refused_mail_is_reported_without_the_key(capsys):
    def post(url, body, headers):
        raise urllib.error.HTTPError(url, 403, "no", None, None)
    send = alerts.mail("re_secret", "soc@example.org", post=post, wait=0)
    send("finding.public", "DOC-A", 9)
    send.waiting.join()
    err = capsys.readouterr().err
    assert "alert 9 could not be sent (HTTPError 403)" in err and "secret" not in err and "soc@" not in err


def test_mail_settings_are_checked_and_both_ways_can_be_used_together():
    assert alerts.from_env({}) is None
    assert alerts.from_env({"LEAKTRACE_RESEND_KEY": "k", "LEAKTRACE_ALERT_MAIL_TO": "a@b.example", "LEAKTRACE_ALERT_URL": "https://chat.example/x"})
    for env in ({"LEAKTRACE_RESEND_KEY": "k"}, {"LEAKTRACE_ALERT_MAIL_TO": "a@b.example"}, {"LEAKTRACE_RESEND_KEY": "k", "LEAKTRACE_ALERT_MAIL_TO": "nobody"}):
        with pytest.raises(ValueError):
            alerts.from_env(env)


# --- a hosted database ---
def test_the_database_password_is_never_shown():
    shown = db_name("postgresql://owner:s3cret@ep-x.eu-central-1.aws.neon.tech/neondb?sslmode=require")
    assert shown == "PostgreSQL at ep-x.eu-central-1.aws.neon.tech" and db_name("leaktrace.db") == "leaktrace.db"


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_an_unreachable_database_is_an_error_without_the_password():
    with pytest.raises(DatabaseGone) as e:
        Central("postgresql://owner:s3cret@127.0.0.1:1/neondb")
    assert "s3cret" not in str(e.value) and e.value.__cause__ is None


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_the_server_goes_on_after_the_database_closed_the_connection():
    import psycopg
    c = open_central(_pg_db())

    def cut():
        with psycopg.connect(PG, autocommit=True) as other:
            other.execute("SELECT pg_terminate_backend(%s)", (c.db.conn.info.backend_pid,))
    alice = c.create_account("Alice")
    cut()
    assert [a["name"] for a in c.accounts()] == ["Alice"]           # a read
    cut()
    c.create_account("Bob")                                         # a write
    assert c.log.size == 2 and c.verify_log()

    def halfway():
        c._event("account.created", {"name": "Carol"}, account_id=alice)
        cut()
        c.db.q("SELECT 1")
    with pytest.raises(DatabaseGone):
        c._tx(halfway)                                              # cut in the middle: nothing of it is kept
    assert c.log.size == 2 and c.verify_log()
    c.create_account("Carol")
    assert c.log.size == 3 and c.verify_log()


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_a_lock_or_a_statement_that_does_not_end_does_not_stop_the_server(monkeypatch):
    """One connection serves everybody, so whatever holds it holds all requests."""
    import psycopg
    monkeypatch.setattr(central, "LOCK_WAIT", "300ms")
    monkeypatch.setattr(central, "WORK", "2s")
    path = _pg_db()
    c = open_central(path)
    c.create_account("Alice")
    with psycopg.connect(path) as other:                            # for example a window with an open transaction, left standing
        other.execute("LOCK TABLE events, accounts IN ACCESS EXCLUSIVE MODE")
        with pytest.raises(DatabaseGone, match="LockNotAvailable"):
            c.accounts()                                            # a read
        with pytest.raises(DatabaseGone, match="LockNotAvailable"):
            c.create_account("Bob")                                 # a write
        with pytest.raises(DatabaseGone, match="LockNotAvailable"), c.db.snapshot():
            c.accounts()                                            # several reads of one moment
        with serve(c) as url:
            assert call(url, "/accounts", ADMIN)[0] == 503
        other.rollback()
    with pytest.raises(DatabaseGone, match="QueryCanceled"):
        c.db.q("SELECT pg_sleep(30)")
    c.create_account("Bob")
    assert [a["name"] for a in c.accounts()] == ["Alice", "Bob"] and c.log.size == 2 and c.verify_log() and not c.db.in_tx


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_the_time_limits_hold_after_a_new_connection_and_in_every_transaction():
    c = open_central(_pg_db())
    now = lambda: c.db.q("SELECT current_setting('lock_timeout'), current_setting('statement_timeout')")
    assert now() == [("30s", "5min")]
    c.db.conn.close()
    assert now() == [("30s", "5min")]
    # the server waits longer for an answer than PostgreSQL works on one, so it never cuts off a statement that is still alive
    assert c.db.conn.patience == central.SILENCE > c.db.q("SELECT EXTRACT(EPOCH FROM INTERVAL '5min')")[0][0] and type(c.db.conn).patience is None
    c.db.q("SELECT set_config('lock_timeout', '0', false)")          # what a connection pooler hands out: a session without them
    assert now() == [("0", "5min")]
    assert c._tx(now) == [("30s", "5min")]
    assert c._tx(lambda: c.db.q("SELECT current_setting('idle_in_transaction_session_timeout')")) == [("5min",)]
    c.db.conn.close()
    with pytest.raises(DatabaseGone), c.db.snapshot():
        c.db.conn.close()
        c.db.q("SELECT 1")
    assert c.create_account("Alice") and c.verify_log()


class Pooler:
    """Stands between the server and PostgreSQL, as a connection pooler does. It can keep a connection and pass no answer on."""

    def __init__(self):
        at = urlsplit(PG)
        self.to, self.lines, self.stuck = (at.hostname, at.port or 5432), [], set()
        self.all_stuck = self.greets = False            # no answer for anybody; the sign-in works, and nothing after it
        self.door = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=self._serve, daemon=True).start()

    def path(self):
        path = _pg_db()
        at = urlsplit(path).netloc
        return path.replace(at, f"{at.rpartition('@')[0]}@127.0.0.1:{self.door.getsockname()[1]}", 1)

    def stick(self):
        """The newest connection gets no answer any more; a new one does."""
        self.stuck.add(len(self.lines))

    def _serve(self):
        with contextlib.suppress(OSError):              # closed
            while True:
                here, there = self.door.accept()[0], socket.create_connection(self.to)
                self.lines.append((here, there))
                for a, b in ((here, there), (there, here)):
                    threading.Thread(target=self._pass_on, args=(a, b, len(self.lines), a is there), daemon=True).start()

    def _pass_on(self, a, b, number, answers):
        with contextlib.suppress(OSError):
            while data := a.recv(65536):
                if not answers or not (self.all_stuck or number in self.stuck):
                    b.sendall(data)
                if answers and self.greets and data.endswith(b"Z\0\0\0\5I"):       # "ready for a query"
                    self.stuck.add(number)
        if number not in self.stuck:                    # one that is stuck does not notice that the server left, and keeps its transaction
            self._end(a, b)

    def _end(self, *sockets):
        for s in sockets:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)

    def close(self):
        self._end(self.door, *(s for pair in self.lines for s in pair))
        self.door.close()


@pytest.fixture
def pooler(monkeypatch):
    for name, value in {"LOCK_WAIT": "8s", "WORK": "2s", "SILENCE": 3, "CONNECT": 2, "PAUSE": 1}.items():
        monkeypatch.setattr(central, name, value)
    p = Pooler()
    yield p
    p.close()


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_a_pooler_that_stays_connected_and_never_answers_does_not_hold_the_server(pooler):
    c = open_central(pooler.path())
    alice = c.create_account("Alice")
    c.db.q("SELECT pg_sleep(1.5)")                      # slow, but alive
    with serve(c) as url:
        pooler.stick()
        assert call(url, "/accounts", ADMIN)[0] == 503
        status, people = call(url, "/accounts", ADMIN)  # over a new connection
        assert status == 200 and [a["name"] for a in people] == ["Alice"]

    def halfway():
        c._event("account.created", {"name": "Bob"}, account_id=alice)
        pooler.stick()
        c.db.q("SELECT 1")
    with pytest.raises(DatabaseGone, match="Silence"):
        c._tx(halfway)                                  # nothing of it is kept
    assert c.log.size == 1 and c.verify_log() and not c.db.in_tx
    c.create_account("Bob")                             # PostgreSQL ended the transaction that the pooler still held, and with it the lock
    assert c.log.size == 2 and c.verify_log() and [a["name"] for a in c.accounts()] == ["Alice", "Bob"]


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_a_change_whose_last_answer_is_lost_is_found_again_and_the_log_still_fits(pooler):
    """PostgreSQL stored it, but the server never heard so. It says "try again" and must not go on with a log that lacks the entry."""
    c = open_central(pooler.path())
    c.create_account("Alice")
    commit = c.db.commit
    c.db.commit = lambda: (pooler.stick(), commit())
    with pytest.raises(DatabaseGone, match="Silence"):
        c.create_account("Bob")
    c.db.commit = commit
    assert not c.db.in_tx and [a["name"] for a in c.accounts()] == ["Alice", "Bob"]
    c.create_account("Carol")
    assert c.log.size == 3 and c.verify_log()


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
@pytest.mark.parametrize("greets", [False, True])
def test_while_the_pooler_answers_nobody_the_requests_do_not_wait_for_each_other(pooler, greets):
    c = open_central(pooler.path())
    c.create_account("Alice")
    with serve(c) as url, ThreadPoolExecutor(8) as pool:
        pooler.stick()
        pooler.greets, pooler.all_stuck = greets, not greets
        started = time.monotonic()
        assert list(pool.map(lambda _: call(url, "/accounts", ADMIN)[0], range(8))) == [503] * 8
        assert time.monotonic() - started < 11          # one waits for its answer, one for a new connection; one after the other would take 17 seconds
        pooler.greets = pooler.all_stuck = False
        time.sleep(central.PAUSE)
        assert call(url, "/accounts", ADMIN)[0] == 200
    assert c.create_account("Bob") and c.log.size == 2 and c.verify_log()


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_a_server_behind_a_pooler_without_an_answer_says_so_instead_of_hanging_at_the_start(pooler):
    pooler.greets = True
    started = time.monotonic()
    with pytest.raises(DatabaseGone, match="Silence"):
        Central(pooler.path())
    assert time.monotonic() - started < 8


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_a_change_of_thousands_of_rows_is_stored_whole_or_not_at_all(pooler):
    c = open_central(pooler.path())
    rows = [(f"row {i}", "x") for i in range(2500)]
    change = lambda rows: c.db.many("INSERT INTO settings(name, value) VALUES (?, ?)", rows)
    stored = lambda: c.db.q("SELECT COUNT(*) FROM settings WHERE name LIKE ?", ("row %",))[0][0]
    c._tx(lambda: change([]))
    c._tx(lambda: change(rows[:1001]))
    assert stored() == 1001

    def halfway():
        change(rows[1001:2100])
        pooler.stick()
        change(rows[2100:])
    with pytest.raises(DatabaseGone, match="Silence"):
        c._tx(halfway)
    assert stored() == 1001
    c._tx(lambda: change(rows[1001:]))
    assert stored() == 2500


def test_a_database_library_that_is_too_old_says_so(monkeypatch):
    psycopg = pytest.importorskip("psycopg")
    central._patient.cache_clear()
    monkeypatch.setattr(psycopg.Connection, "wait", lambda self, gen, interval=0.1: None)       # as before version 3.3.6
    with pytest.raises(ValueError, match=r"too old .* pip install"):
        Central("postgresql://nobody@127.0.0.1:1/none")


@pytest.mark.skipif(not PG, reason="needs LEAKTRACE_TEST_PG")
def test_two_servers_on_one_database_keep_one_log():
    path = _pg_db()
    one, two = open_central(path), open_central(path)
    one.create_account("Alice")
    two.create_account("Bob")
    one.create_account("Carol")
    assert one.log.size == 3 and one.verify_log() and {a["name"] for a in one.accounts()} == {"Alice", "Bob", "Carol"}


def test_a_lost_database_is_a_503_so_devices_try_again(tmp_path):
    c = open_central(tmp_path / "lt.db")

    def gone():
        raise DatabaseGone("the database did not answer; try again")
    c.accounts = gone
    with serve(c) as url:
        assert call(url, "/accounts", ADMIN)[0] == 503


# --- settings file and notice ---
def test_the_settings_file_is_made_once_and_never_repeats_a_bad_line(tmp_path, monkeypatch):
    for name in ("LEAKTRACE_DB", "LEAKTRACE_RESEND_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(os, "environ", dict(os.environ))      # what the file sets must not reach the other tests
    f = tmp_path / "services.txt"
    cli.services(f)
    assert "LEAKTRACE_DB" in f.read_text() and "LEAKTRACE_DB" not in os.environ      # all lines start with #
    f.write_text("\ufeff# note\n\nLEAKTRACE_RESEND_KEY = \"re_1\"\nLEAKTRACE_DB=postgresql://u:p@h/db?a=b\n", encoding="utf-8")
    monkeypatch.setenv("LEAKTRACE_DB", "mine")
    cli.services(f)
    assert os.environ["LEAKTRACE_RESEND_KEY"] == "re_1" and os.environ["LEAKTRACE_DB"] == "mine"
    monkeypatch.delenv("LEAKTRACE_RESEND_KEY")
    f.write_text("LEAKTRACE_PASSWORD=s3cret\n")
    with pytest.raises(ValueError) as e:
        cli.services(f)
    assert "line 1" in str(e.value) and "s3cret" not in str(e.value)


def test_the_notice_warns_until_it_names_the_mail_service(tmp_path, monkeypatch):
    monkeypatch.setenv("LEAKTRACE_RESEND_KEY", "re_1")
    monkeypatch.setenv("LEAKTRACE_ALERT_MAIL_TO", "soc@example.org")
    c = central_from_folder(str(tmp_path / "lt.db"), tmp_path / "keys")
    assert c.alert is not None and any("Resend" in w for w in c.set_policy(POLICY))
    assert not any("Resend" in w for w in c.set_policy(POLICY | {"recipients": "Resend, for alert mails", "transfers": "USA"}))


# --- the 3D view ---
def test_the_3d_view_shows_kinds_and_heads_but_no_names(tmp_path):
    c, r = with_release(tmp_path / "lt.db", d1(FakeD1()))
    pins.exchange(c)
    with serve(c) as url:
        assert call(url, "/chain")[0] == 401
        status, got = call(url, "/chain", ADMIN)
    assert status == 200 and got["kinds"] == ["account.created", "document.registered", "document.released", "release.person"]
    assert [(h["size"], h["held"], h["witnesses"]) for h in got["heads"]] == [(4, ["Cloudflare D1"], 0)]
    assert "Alice" not in json.dumps(got) and "DOC-A" not in json.dumps(got)
    assert c.chain(1, last=1)["kinds"] == ["release.person"] and c.chain(1, last=1)["start"] == 3


def test_the_3d_page_loads_scripts_from_this_server_only(tmp_path):
    with serve(open_central(tmp_path / "lt.db")) as url:
        page = {}
        for path, kind in (("/", "text/html"), ("/3d", "text/html"), ("/three/three.module.min.js", "text/javascript"), ("/three/three.core.min.js", "text/javascript"),
                           ("/three/OrbitControls.js", "text/javascript"), ("/three/loaders/GLTFLoader.js", "text/javascript"), ("/web/anime.umd.min.js", "text/javascript"),
                           ("/web/look.js", "text/javascript"), ("/web/look.css", "text/css"), ("/web/log.glb", "model/gltf-binary"), ("/web/log.webp", "image/webp"),
                           ("/web/geist.woff2", "font/woff2")):
            with urllib.request.urlopen(url + path) as r:
                assert r.headers["Content-Type"].startswith(kind)
                page[path], csp = r.read(), r.headers["Content-Security-Policy"]
                assert len(page[path]) > 1000 and "http" not in csp
                scripts = csp.split("script-src ")[1].split(";")[0]
                assert "'self'" in scripts and "unsafe" not in scripts and ("sha256-" in scripts) == (kind == "text/html")
        for path in ("/", "/3d"):          # everything a page names is on this server
            for ref in re.findall(r'(?:src|href)="(/(?:web|three)/[^"]+)"|(?:import|loadAsync)\("(/[^"]+)"\)', page[path].decode()):
                with urllib.request.urlopen(url + "".join(ref)) as r:
                    assert r.status == 200
        for path in ("/three/LICENSE", "/web/LICENSES.txt", "/three/../central.py", "/web/../keystore.py"):
            assert call(url, path)[0] == 401
