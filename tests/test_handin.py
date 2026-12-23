"""Links with which people without an account hand in a copy (handin.py)."""
import base64
import http.client
import json
import threading
import urllib.request

import pytest
from test_central import ADMIN, POLICY, agree, call, dbpath, open_central  # noqa: F401
from test_leakwatch import synthetic_doc

from leaktrace import cli, handin, sharing
from leaktrace.central import CentralError, make_server

TEXT = synthetic_doc(4)
SECRET = "nothing to do with the protected document " * 12


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = open_central(dbpath)
    c.master_key = b"m" * 32
    c.set_policy(POLICY)
    c.register_document("PLAN", "Plan", TEXT)
    c.console_url = "http://127.0.0.1:1"
    handin._lately.clear()
    return c


@pytest.fixture
def urls(c):
    """The console's door, and the one for people outside."""
    doors = [make_server(c, ADMIN), make_server(c, None, public=True)]
    for s in doors:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield [f"http://127.0.0.1:{s.server_address[1]}" for s in doors]
    for s in doors:
        s.shutdown()
        s.server_close()


def secret(got: dict) -> str:
    return got["address"].split("#")[1]


def details(c, kind):
    return [json.loads(d) for (d,) in c.db.q("SELECT detail FROM events WHERE kind=? AND erased=0 ORDER BY idx", (kind,))]


def test_a_copy_from_somebody_without_an_account_becomes_a_finding(c, urls):
    console, outside = urls
    got = call(console, "/hand-in/links", ADMIN, "POST", {"name": " Suppliers  2027 "})[1]
    s = secret(got)
    assert got["address"].startswith("http://127.0.0.1:1/hand-in#") and len(s) > 40
    about = call(outside, "/hand-in/about", s)[1]
    assert about["organisation"] == POLICY["organisation"] and about["contact"] and "name" not in about
    same = [call(outside, "/hand-in", s, "POST", b) for b in (
        {"text": "Fwd: look at this\n" + TEXT, "source": "a chat group"}, {"content_b64": base64.b64encode(SECRET.encode()).decode(), "source": "paper"})]
    assert same == [(200, {"received": True})] * 2                              # the answer says nothing about a match
    held = c.db.q("SELECT sealed FROM hand_in_waiting")
    assert len(held) == 2 and not any(b"chat group" in bytes(b) or TEXT[:40].encode() in bytes(b) for (b,) in held)
    assert not details(c, "report.received") and call(console, "/hand-in/links", ADMIN)[1]["links"][0]["waiting"] == 2
    assert handin.work(c) == 2 and handin.work(c) == 0
    assert [(r["matches"], r["source"], r["via"]) for r in details(c, "report.received")] == [(1, "a chat group", "Suppliers 2027"), (0, "paper", "Suppliers 2027")]
    [f] = details(c, "finding.reported")
    assert f["via"] == "Suppliers 2027" and f["reported_by"] is None and f["containment"] > .9
    assert c.db.q("SELECT count(*) FROM hand_in_waiting") == [(0,)] and c.verify_log()
    [row] = call(console, "/hand-in/links", ADMIN)[1]["links"]
    assert (row["name"], row["state"], row["received"], row["waiting"]) == ("Suppliers 2027", "open", 2, 0)
    assert s not in json.dumps([[str(x) for x in r] for r in c.db.q("SELECT * FROM events") + c.db.q("SELECT * FROM hand_in_links")])


def test_the_door_for_people_outside_has_nothing_else(c, urls):
    _, outside = urls
    a = c.create_account("Alice")
    t = c.issue_user_token(a)
    for path in ("/files", "/trust", "/log/head", "/accounts", "/hand-in/links", "/whoami", "/web/personal.js", "/3d", "/web/../console.html"):
        for token in (ADMIN, t, ""):
            assert call(outside, path, token)[0] in (401, 404), path
    assert call(outside, "/login", None, "POST", {"address": "a", "password": "b"})[0] == 404
    assert call(outside, "/hand-in/links", ADMIN, "POST", {"name": "x"})[0] == 401      # not even for the administrator
    for path in ("/", "/hand-in", "/web/look.css", "/web/handin.js"):
        with urllib.request.urlopen(outside + path, timeout=5) as r:
            page = r.read()
            assert r.status == 200 and "default-src 'none'" in r.headers["Content-Security-Policy"] and r.headers["Referrer-Policy"] == "no-referrer"
    assert b"Bearer" in page


def test_a_link_ends_and_nothing_goes_in_without_one(c, urls):
    console, outside = urls
    now = [c.clock()]
    c.clock = lambda: now[0]
    first = call(console, "/hand-in/links", ADMIN, "POST", {"name": "one"})[1]
    second = secret(call(console, "/hand-in/links", ADMIN, "POST", {"name": "two", "ends": int(now[0]) + 100})[1])
    assert call(console, f"/hand-in/links/{first['link']}/end", ADMIN, "POST", {})[1] == {"ended": True}
    now[0] += 200
    for s in (secret(first), second, "", "x" * 43, ADMIN):
        assert call(outside, "/hand-in", s, "POST", {"text": TEXT, "source": "x"})[0] == 403
        assert call(outside, "/hand-in/about", s)[0] == 403
    assert not c.db.q("SELECT 1 FROM hand_in_waiting")
    assert {x["name"]: x["state"] for x in handin.links(c)["links"]} == {"one": "ended", "two": "expired"}
    with pytest.raises(CentralError, match="has ended"):
        handin.end(c, first["link"])
    for bad in ({"name": ""}, {"name": "x" * 121}, {"name": "x", "ends": int(now[0]) - 1}, {"name": "x", "ends": "soon"}):
        assert call(console, "/hand-in/links", ADMIN, "POST", bad)[0] == 400
    assert [d["name"] for d in details(c, "handin.ended")] == ["one"]


def test_only_so_much_comes_in(c, urls, monkeypatch):
    _, outside = urls
    s, other = secret(handin.add(c, "one", None)), secret(handin.add(c, "two", None))
    monkeypatch.setattr(handin, "PER_HOUR", 2)
    send = lambda x: call(outside, "/hand-in", x, "POST", {"text": "words", "source": "x"})  # noqa: E731
    assert [send(s)[0] for _ in range(3)] == [200, 200, 429] and send(other)[0] == 200
    monkeypatch.setattr(handin, "WAITING", 3)
    assert send(other)[0] == 429
    handin.work(c)
    monkeypatch.setattr(handin, "PER_HOUR", 9)
    assert send(other)[0] == 200
    assert call(outside, "/hand-in", other, "POST", {"text": " ", "source": "x"})[0] == 400
    assert call(outside, "/hand-in", other, "POST", {"content_b64": "%%%", "source": "x"})[0] == 400
    # too large: refused by its stated length, before it is read
    host = outside.split("//")[1]
    h = http.client.HTTPConnection(host, timeout=5)
    h.putrequest("POST", "/hand-in")
    h.putheader("Authorization", "Bearer " + other)
    h.putheader("Content-Length", str(200 * 2 ** 20))
    h.endheaders()
    assert h.getresponse().status == 400


def test_a_file_that_breaks_its_reader_is_noted_and_given_up(c):
    s = secret(handin.add(c, "one", None))
    zipped = b"PK\x03\x04" + bytes(range(256)) * 20
    assert handin.take(c, s, lambda: {"content_b64": base64.b64encode(zipped).decode(), "source": "a\0b"})[0] == 200
    handin.work(c)
    [r] = details(c, "report.received")
    assert r["unreadable"] and r["matches"] == 0 and r["source"] == "a b"
    handin.take(c, s, lambda: {"text": TEXT, "source": "x"})
    c.db.q("UPDATE hand_in_waiting SET tries=2")                                # as after two restarts in the middle of it
    handin.work(c)
    assert "ended the server twice" in details(c, "report.received")[1]["unreadable"] and not c.db.q("SELECT 1 FROM hand_in_waiting")


def test_a_photo_of_a_page_and_a_typed_code_lead_to_the_view(c):
    pytest.importorskip("pypdfium2")
    from leaktrace import ocr
    ben = c.create_account("Ben")
    c.register_document("LOOK", "Look", synthetic_doc(6), content=synthetic_doc(6).encode())
    sharing.share(c, "LOOK", "person", ben, look_only=True)
    got = c.view_page(ben, "LOOK", "s1", 1)
    from leaktrace import screencode
    s = secret(handin.add(c, "one", None))
    handin.take(c, s, lambda: {"text": screencode.code(c.master_key, got["log_index"]), "source": "read from a photo"})
    if ocr.program():
        handin.take(c, s, lambda: {"content_b64": got["png_b64"], "source": "the photo"})
    handin.work(c)
    seen = details(c, "finding.screen")
    assert len(seen) == (2 if ocr.program() else 1) and all(x["view"] == got["log_index"] and x["via"] == "one" for x in seen)


def test_what_strangers_wrote_goes_when_its_time_is_over(c):
    now = [c.clock()]
    c.clock = lambda: now[0]
    s = secret(handin.add(c, "one", None))
    handin.take(c, s, lambda: {"text": "words", "source": "call me on this number"})
    handin.work(c)
    now[0] += 86400 * (c.policy()["keep_days"] + 1)
    c.purge()
    assert not details(c, "report.received") and c.verify_log()


def test_a_link_needs_somebody_to_name(dbpath):  # noqa: F811
    c = open_central(dbpath)
    c.master_key = b"m" * 32
    with pytest.raises(CentralError, match="who runs this server"):
        handin.add(c, "one", None)


def test_the_address_for_people_outside_must_be_encrypted(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LEAKTRACE_HAND_IN_URL", "http://report.example.org")
    assert cli.start(["--home", str(tmp_path), "--no-browser", "--no-devices", "--port", "0"]) == 1
    assert "must start with https" in capsys.readouterr().err
