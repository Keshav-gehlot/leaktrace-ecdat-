"""Live work accounts (connect.py) against stand-ins: what is opened, what is never opened, and how it ends."""
import imaplib
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from fake_google import Google, message
from test_central import ADMIN, DIST, LOGK, POLICY, dbpath  # noqa: F401 (dbpath is a fixture)
from test_leakwatch import synthetic_doc
from test_mail import Clock, http
from test_services import serve

from leaktrace import connect, privacy
from leaktrace.central import Central, CentralError

PLAN = synthetic_doc(1)
ON = POLICY | {"accounts": ["mail", "drive"], "work_domains": "example.org"}


@pytest.fixture
def c(dbpath):  # noqa: F811
    c = Central(dbpath, clock=Clock(), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(ON)
    c.asha, c.ben = c.create_account("Asha", "finance"), c.create_account("Ben")
    c.register_document("PLAN", "Plan", PLAN, roles=["finance"])
    c.g = c.google_web = Google(c.clock)
    c.google, c.console_url = c.g.client, "http://127.0.0.1:8750"
    for a in (c.asha, c.ben):
        agree(c, a)
    return c


def agree(c, who, answer="agreed"):
    c.answer_notice(who, None, c.notice(who, None)["version"], answer)


def connected(c, who=None, parts=("mail", "drive")):
    who = who or c.asha
    q = parse_qs(urlsplit(connect.ask_google(c, who, parts)).query)
    return connect.finish_google(c, who, "code-1", q["state"][0])["id"]


def events(c, *kinds):
    return [(k, json.loads(d)) for k, d in c.db.q("SELECT kind, detail FROM events ORDER BY idx") if k in kinds]


FOUND = ("finding.mail", "finding.drive", "drive.closed")


# --- switched on or not ---------------------------------------------------------------------
def test_off_until_the_notice_says_so(c):
    c.set_policy(POLICY)
    agree(c, c.asha)
    with pytest.raises(CentralError, match="not switched this on"):
        connect.ask_google(c, c.asha, ["mail"])
    c.imap_host = "imap.example.org"
    with pytest.raises(CentralError, match="not switched this on"):
        connect.connect_mailbox(c, c.asha, "asha@example.org", "pw")
    text = privacy.as_text(privacy.notice(c.policy()))
    assert "work mail" not in text and "Drive (" not in text and "encrypted permission" not in text


def test_switching_it_on_is_a_new_notice_for_everybody(c):
    c.set_policy(POLICY)
    agree(c, c.asha)
    c.set_policy(ON | {"accounts": ["mail"]})
    assert not c.notice_ok(c.asha)
    text = privacy.as_text(c.notice(c.asha, None))
    assert "opens it only if that is somebody outside example.org" in text and "never opens mail you receive" in text and "Google Drive" not in text
    assert any("Barbulescu" in w for w in c.warnings(c.policy()))


@pytest.mark.parametrize("given,why", [
    ({"accounts": ["mail"]}, "own mail domains"), ({"accounts": ["mail"], "work_domains": "gmail.com"}, "private accounts"),
    ({"accounts": ["mail"], "work_domains": "example"}, "neither a domain"), ({"accounts": ["mail"], "work_domains": "@example.org"}, "neither a domain")])
def test_domains_that_make_no_sense_are_refused(given, why):
    with pytest.raises(ValueError, match=why):
        privacy.policy_from(POLICY | given)


def test_one_test_address_at_a_public_service_is_possible():
    p = privacy.policy_from(POLICY | {"accounts": ["mail"], "work_domains": "me.test@gmail.com Example.ORG"})
    assert p["work_domains"] == "me.test@gmail.com, example.org"
    work = connect.domains(p["work_domains"])
    assert connect.ours("Me.Test@gmail.com", work) and not connect.ours("other@gmail.com", work) and not connect.ours("x@sub.example.org", work)


# --- connecting -------------------------------------------------------------------------------
def test_the_question_to_google_asks_for_reading_only(c):
    u = urlsplit(connect.ask_google(c, c.asha, ["mail"]))
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert u.netloc == "accounts.google.com" and q["redirect_uri"] == "http://127.0.0.1:8750/" and q["code_challenge_method"] == "S256"
    assert q["scope"].split() == ["openid", "email", "https://www.googleapis.com/auth/gmail.readonly"]
    connect.finish_google(c, c.asha, "code-1", q["state"])
    import base64
    import hashlib
    assert base64.urlsafe_b64encode(hashlib.sha256(c.g.exchanged["code_verifier"].encode()).digest()).decode().rstrip("=") == q["code_challenge"]


def test_an_answer_counts_once_in_time_and_for_the_same_person(c):
    state = lambda: parse_qs(urlsplit(connect.ask_google(c, c.asha, ["mail"])).query)["state"][0]
    s = state()
    with pytest.raises(CentralError, match="somebody else"):
        connect.finish_google(c, c.ben, "code-1", s)
    with pytest.raises(CentralError):
        connect.finish_google(c, c.asha, "code-1", s)        # used up by the wrong person
    s = state()
    c.clock.now += connect.ANSWER_WITHIN
    with pytest.raises(CentralError, match="too old"):
        connect.finish_google(c, c.asha, "code-1", s)
    with pytest.raises(CentralError):
        connect.finish_google(c, c.asha, "code-1", "made up")
    assert not c.db.q("SELECT 1 FROM connections")


@pytest.mark.parametrize("change,why", [({"email": "asha@gmail.com"}, "not a work account"), ({"verified": False}, "did not say which"),
                                        ({"scope": "openid email"}, "did not tick")])
def test_what_does_not_fit_is_given_back_to_google_at_once(c, change, why):
    vars(c.g).update(change)
    with pytest.raises(CentralError, match=why):
        connected(c)
    assert c.g.revoked == ["refresh-1"] and not c.db.q("SELECT 1 FROM connections") and not events(c, "account.connected")


def test_the_permission_is_stored_encrypted_and_never_shown(c):
    cid = connected(c)
    (secret,), = c.db.q("SELECT secret FROM connections")
    assert b"refresh-1" not in bytes(secret) and connect._secret(c, cid, secret) == "refresh-1"
    for text in (json.dumps(connect.report(c, None)), json.dumps(connect.report(c, c.asha)), json.dumps(c.my_data(c.asha)),
                 json.dumps(events(c, "account.connected"))):
        assert "refresh-1" not in text and "asha@example.org" in text
    assert connect.report(c, c.ben)["connections"] == []


def test_somebody_elses_account_cannot_be_connected_twice(c):
    connected(c)
    with pytest.raises(CentralError, match="somebody else has connected"):
        connected(c, c.ben)


# --- mail ---------------------------------------------------------------------------------------
def test_only_mail_that_goes_outside_is_opened(c):
    before = c.g.send(to="x@rival.example", text=PLAN)
    c.clock.now += 10
    cid = connected(c, parts=["mail"])
    c.clock.now += 10
    inside = c.g.send(to="Ben <ben@example.org>", text=PLAN)
    other = c.g.send(to="friend@else.example", text="Dinner tonight?")
    leak = c.g.send(to="ben@example.org", bcc="Someone <s@Rival.example>", text="As promised", files=[("notes.bin", PLAN.encode())])
    got = connect.look(c, cid)
    assert (got["opened"], got["found"]) == (2, 1)
    assert sorted(c.g.opened()) == [other, leak] and inside not in c.g.opened() and before not in c.g.opened()
    (kind, d), = events(c, *FOUND)
    assert kind == "finding.mail" and d["outside"] == ["rival.example"] and d["sent_at"] == int(c.clock()) and d["containment"] > .9
    assert "Someone" not in json.dumps(d) and "s@" not in json.dumps(d)
    c.clock.now += 1000
    assert connect.look(c, cid)["found"] == 0 and len(events(c, *FOUND)) == 1 and sorted(c.g.opened()) == [other, leak]
    assert c.timeline(c.asha)[-1]["kind"] == "finding.mail" and c.verify_log()


def test_a_stop_in_between_loses_no_message(c, monkeypatch):
    cid = connected(c, parts=["mail"])
    c.clock.now += 5
    for i in range(5):
        c.g.send(to="x@rival.example", text=f"note {i}")
    c.g.send(to="x@rival.example", text=PLAN)
    monkeypatch.setattr(connect, "AT_ONCE", 2)
    assert connect.look(c, cid)["opened"] == 2 and connect.report(c, c.asha)["connections"][0]["waiting"] == 4
    c.g.fail["format=raw"] = (429, {})
    assert "pause" in connect.look(c, cid)["why"]
    c.g.fail.clear()
    c.clock.now += 5000
    assert connect.look(c, cid)["opened"] == 2 and connect.look(c, cid)["found"] == 1


def test_a_message_that_is_gone_again_is_no_trouble(c):
    cid = connected(c, parts=["mail"])
    i = c.g.send(to="x@rival.example", text=PLAN)
    c.g.fail[f"messages/{i}"] = (404, {})
    assert connect.look(c, cid) == {"opened": 0, "found": 0}


# --- Drive ---------------------------------------------------------------------------------------
def test_only_files_open_to_outsiders_are_opened(c):
    mine = c.g.share("private.txt", PLAN.encode())
    inside = c.g.share("team.txt", PLAN.encode(), "ben@example.org", "example.org")
    foreign = c.g.share("theirs.txt", PLAN.encode(), "anyone", mine=False)
    folder = c.g.share("folder", b"", "anyone", kind="application/vnd.google-apps.folder")
    leak = c.g.share("plan copy.txt", PLAN.encode(), "s@rival.example")
    link = c.g.share("Plan", PLAN.encode(), "anyone", kind="application/vnd.google-apps.document")
    cid = connected(c, parts=["drive"])
    assert connect.look(c, cid)["found"] == 2
    assert sorted(c.g.opened()) == [leak, link] and {mine, inside, foreign, folder}.isdisjoint(c.g.opened())
    a, b = [d for _, d in events(c, *FOUND)]
    assert (a["path"], a["reach"], a["outside"]) == ("plan copy.txt", "outside", ["rival.example"]) and (b["path"], b["reach"]) == ("Plan", "anyone")
    assert connect.look(c, cid) == {"opened": 0, "found": 0}


def test_a_file_that_is_shared_later_changed_and_closed(c):
    f = c.g.share("p.txt", PLAN.encode())
    cid = connected(c, parts=["drive"])
    connect.look(c, cid)
    assert not c.g.opened() and not c.db.q("SELECT 1 FROM connected_items")       # nothing is kept about files nobody outside can open
    c.g.open_to(f, "s@rival.example")
    connect.look(c, cid)
    c.g.open_to(f, "s@rival.example", "t@rival.example")       # still only named people: no second alert
    connect.look(c, cid)
    c.g.open_to(f, "anyone")                                   # now everybody with the link: that is worse
    connect.look(c, cid)
    assert [(k, d.get("reach")) for k, d in events(c, *FOUND)] == [("finding.drive", "outside"), ("finding.drive", "anyone")]
    c.g.open_to(f)
    connect.look(c, cid)
    kind, d = events(c, *FOUND)[-1]
    assert kind == "drive.closed" and "no longer open" in d["why"] and not c.db.q("SELECT 1 FROM connected_items")
    c.g.open_to(f, "anyone")
    connect.look(c, cid)
    c.g.edit(f, b"nothing of it is left in this file now")
    connect.look(c, cid)
    assert "no longer holds" in events(c, *FOUND)[-1][1]["why"]
    c.g.edit(f, PLAN.encode())
    connect.look(c, cid)
    c.g.bin(f)
    connect.look(c, cid)
    assert [k for k, _ in events(c, *FOUND)][-2:] == ["finding.drive", "drive.closed"]


def test_a_file_that_cannot_be_read_this_time_closes_nothing(c):
    f = c.g.share("p.txt", PLAN.encode(), "anyone")
    cid = connected(c, parts=["drive"])
    connect.look(c, cid)
    c.g.edit(f, PLAN.encode())
    c.g.fail["alt=media"] = (403, {"error": {"message": "cannotDownloadAbusiveFile"}})
    assert "refused it" in connect.look(c, cid)["why"]
    assert [k for k, _ in events(c, *FOUND)] == ["finding.drive"]


def test_a_deleted_google_account_is_nobody_outside(c):
    f = c.g.share("p.txt", PLAN.encode())
    c.g.files[f]["permissions"].append({"type": "user", "emailAddress": "", "deleted": True})
    cid = connected(c, parts=["drive"])
    assert connect.look(c, cid) == {"opened": 0, "found": 0} and not c.g.opened()


@pytest.mark.parametrize("headers,found", [
    (['"Rao, Asha" <asha@example.org>, x@rival.example'], ["asha@example.org", "x@rival.example"]), (["undisclosed-recipients:;"], []), ([], []),
    (["a <b> c <ben@example.org>, <<x@rival.example>"], ["ben@example.org", "x@rival.example"]), (['"boss@rival.example" <ben@example.org>'], ["ben@example.org"])])
def test_who_a_message_goes_to(headers, found):
    assert connect.recipients(headers) == found


def test_one_odd_message_does_not_hold_up_the_others(c):
    cid = connected(c, parts=["mail"])
    odd = c.g.send(to="x@rival.example", text="odd")
    c.g.send(to="x@rival.example", text=PLAN)
    real = c.google_web

    def web(method, url, *a):
        return (200, b"{}") if f"messages/{odd}?format=raw" in url else real(method, url, *a)
    c.google_web = web
    assert "KeyError" in connect.look(c, cid)["why"]
    c.clock.now += 1000
    assert connect.look(c, cid)["found"] == 1
    c.google_web = real
    c.clock.now += 1000
    assert connect.look(c, cid)["opened"] == 1 and connect.report(c, c.asha)["connections"][0]["waiting"] == 0


# --- how it stops ----------------------------------------------------------------------------------
def test_nothing_is_read_before_the_current_notice_is_answered(c):
    cid = connected(c, parts=["mail"])
    c.g.send(to="x@rival.example", text=PLAN)
    c.set_policy(ON | {"contact": "new@example.org"})
    n = len(c.g.asked)
    assert "paused until you have answered" in connect.look(c, cid)["why"] and len(c.g.asked) == n
    agree(c, c.asha)
    assert connect.look(c, cid)["found"] == 1


@pytest.mark.parametrize("how", ["person", "administrator", "does not agree", "withdraws", "erased", "policy", "domain"])
def test_every_way_to_end_it_ends_it_at_once_and_at_google(c, how):
    cid = connected(c)
    c.g.share("p.txt", PLAN.encode(), "anyone")
    {"person": lambda: connect.route(c, c.asha, "POST", [cid, "remove"], dict), "administrator": lambda: connect.route(c, None, "POST", [cid, "remove"], dict),
     "does not agree": lambda: agree(c, c.asha, "declined"), "withdraws": lambda: agree(c, c.asha, "withdrawn"), "erased": lambda: c.erase_account(c.asha, now=True),
     "policy": lambda: c.set_policy(POLICY), "domain": lambda: c.set_policy(ON | {"work_domains": "other.example"})}[how]()
    assert connect.report(c, None)["connections"] == [] and connect.look(c, cid) == {"opened": 0, "found": 0} and not c.g.opened()
    assert not c.db.q("SELECT 1 FROM connected_items") and c.db.q("SELECT address FROM connections") == [("",)]
    c.g.fail["/revoke"] = (503, {})
    connect.give_back(c)
    assert c.db.q("SELECT COUNT(*) FROM connections")[0][0] == 1        # Google did not hear it yet: tried again
    c.g.fail.clear()
    connect.give_back(c)
    assert c.g.revoked == ["refresh-1"] and not c.db.q("SELECT 1 FROM connections")
    if how != "erased":
        assert events(c, "account.disconnected")[0][1]["address"] == "asha@example.org"
    assert c.verify_log()


@pytest.mark.parametrize("where", ["while listing", "while reading"])
@pytest.mark.parametrize("how", ["person", "withdraws", "new notice"])
def test_an_end_in_the_middle_of_a_look_counts_at_once(c, how, where):
    for i in range(4):
        c.g.share(f"p{i}.txt", PLAN.encode(), "anyone")
    cid, real = connected(c, parts=["drive"]), c.google_web
    stop = {"person": lambda: connect.route(c, c.asha, "POST", [cid, "remove"], dict), "withdraws": lambda: agree(c, c.asha, "withdrawn"),
            "new notice": lambda: c.set_policy(ON | {"contact": "new@example.org"})}[how]

    def web(method, url, *a):
        got = real(method, url, *a)
        if ("/files?" if where == "while listing" else "alt=media") in url and c.google_web is web:
            c.google_web = real
            stop()
        return got
    c.google_web = web
    got = connect.look(c, cid)
    assert len(c.g.opened()) == (where == "while reading") and got["found"] <= (how == "new notice" and where == "while reading")
    if how == "new notice":
        assert connect.report(c, c.asha)["connections"][0]["opened"] == len(c.g.opened())
    left = c.db.q("SELECT COUNT(*) FROM connected_items")[0][0]
    assert left == 0 or how == "new notice" and where == "while reading"       # not even the names of the files stay behind


def test_mail_sent_while_it_was_switched_off_is_never_read(c):
    cid = connected(c)
    c.clock.now += 10
    c.set_policy(ON | {"accounts": ["drive"]})
    agree(c, c.asha)
    between = c.g.send(to="x@rival.example", text=PLAN)
    c.clock.now += 3600
    c.set_policy(ON)
    agree(c, c.asha)
    assert connected(c) == cid
    c.clock.now += 10
    after = c.g.send(to="x@rival.example", text=PLAN)
    assert connect.look(c, cid)["found"] == 1 and c.g.opened() == [after] and between not in c.g.opened()


def test_a_long_pause_finds_nothing_twice(c):
    cid = connected(c, parts=["mail"])
    c.g.send(to="x@rival.example", text=PLAN)
    assert connect.look(c, cid)["found"] == 1
    c.set_policy(ON | {"contact": "new@example.org"})
    for _ in range(4):
        c.clock.now += 86400
        assert "paused" in connect.look(c, cid)["why"]
    agree(c, c.asha)
    assert connect.look(c, cid) == {"opened": 0, "found": 0}


def test_a_second_try_that_is_refused_leaves_the_connection_alone(c):
    cid = connected(c)
    c.g.scope = "openid email"
    with pytest.raises(CentralError, match="did not tick"):
        connected(c)
    with pytest.raises(CentralError, match="did not tick|somebody else"):
        connected(c, c.ben)
    assert not c.g.revoked and "why" not in connect.look(c, cid)


@pytest.mark.parametrize("kind", ["google", "mailbox"])
def test_a_service_taken_out_of_the_settings_is_named(c, box, kind):
    cid = connected(c) if kind == "google" else connect.connect_mailbox(c, c.asha, "asha@example.org", "app-pw")["id"]
    c.google, c.imap_host, c.imap = None, "", None
    assert "any more" in connect.look(c, cid)["why"]


def test_only_what_the_notice_still_allows_is_read(c):
    cid = connected(c)
    c.set_policy(ON | {"accounts": ["drive"]})
    agree(c, c.asha)
    c.g.asked.clear()
    c.g.send(to="x@rival.example", text=PLAN)
    connect.look(c, cid)
    assert connect.report(c, c.asha)["connections"][0]["reads"] == ["drive"] and not any("gmail" in u for u in c.g.paths())


def test_a_permission_google_ended_is_asked_for_again_and_goes_on_where_it_stopped(c):
    cid = connected(c, parts=["mail"])
    c.g.refresh = "refresh-2"               # as after seven days for an OAuth client in testing
    assert "Connect the account again" in connect.look(c, cid)["why"]
    c.clock.now += 86400
    assert connect.report(c, c.asha)["connections"][0]["broken"] and connect.due(c) == []
    c.g.send(to="x@rival.example", text=PLAN)
    c.clock.now += 86400
    assert connected(c, parts=["mail"]) == cid and connect.due(c) == [cid] and connect.look(c, cid)["found"] == 1
    assert not c.g.revoked


def test_accounts_are_looked_at_every_quarter_of_an_hour(c):
    cid = connected(c)
    assert connect.due(c) == [cid]
    connect.look(c, cid)
    assert connect.due(c) == []
    connect.route(c, c.asha, "POST", [cid, "check"], dict)
    assert connect.due(c) == [cid]
    connect.look(c, cid)
    c.clock.now += connect.EVERY
    assert connect.due(c) == [cid]


@pytest.mark.parametrize("answer,why", [((403, {"error": {"errors": [{"reason": "userRateLimitExceeded"}]}}), "pause"),
                                        ((500, {}), "pause"), ((403, {"error": {"message": "accessNotConfigured"}}), "not switched on"), ((400, {}), "refused")])
def test_troubles_at_google_are_told_in_words_and_tried_again(c, answer, why):
    cid = connected(c, parts=["mail"])
    c.g.fail["/messages"] = answer
    assert why in connect.look(c, cid)["why"]
    r = connect.report(c, c.asha)["connections"][0]
    assert why in r["trouble"] and not r["broken"]


# --- any other mail server ---------------------------------------------------------------------------
class Box:
    """A mail server with one mailbox, as imaplib shows it."""
    validity, password, folders = 7, "app-pw", (b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren \\Sent) "/" "Gesendet"')

    def __init__(self):
        self.mail, self.log = {}, []

    def login(self, address, password):
        if password != self.password:
            raise imaplib.IMAP4.error("no")

    def list(self):
        return "OK", list(self.folders)

    def select(self, name, readonly=False):
        self.log.append((name, readonly))
        return "OK", [b"1"]

    def response(self, code):
        return code, [str(self.validity if code == "UIDVALIDITY" else max(self.mail, default=0) + 1).encode()]

    def uid(self, command, *a):
        if command == "SEARCH":
            start = int(a[1].split()[1].split(":")[0])
            return "OK", [b" ".join(str(n).encode() for n in sorted(self.mail) if n >= start or n == max(self.mail))]
        self.log.append(a)
        if (m := self.mail.get(int(a[0]))) is None:
            return "OK", [None]
        data = m.as_bytes() if "BODY.PEEK[]" in a[1] else "".join(f"{k}: {m[k]}\r\n" for k in ("To", "Cc", "Bcc", "Date") if m[k]).encode()
        return "OK", [(b"1 (UID %d RFC822.SIZE %d BODY[] {%d}" % (int(a[0]), len(m.as_bytes()), len(data)), data), b")"]

    def logout(self):
        self.log.append("logout")


@pytest.fixture
def box(c):
    c.imap_host, b = "imap.example.org", Box()
    c.imap = lambda _: b
    b.mail[4] = message(to="x@rival.example", text=PLAN)         # sent before the account was connected
    return b


def test_a_mailbox_on_another_server(c, box):
    cid = connect.connect_mailbox(c, c.asha, "Asha@example.org", "app-pw")["id"]
    box.mail |= {5: message(to="ben@example.org", text=PLAN), 6: message(to="x@rival.example", text=PLAN), 8: message(cc="y@else.example", text="hello")}
    assert connect.look(c, cid) == {"opened": 2, "found": 1}
    opened = [a[0] for a in box.log if isinstance(a, tuple) and a[1] == "(BODY.PEEK[])"]
    assert opened == ["6", "8"] and all(ro is True for name, ro in [x for x in box.log if x[0] == '"Gesendet"']) and box.log[-1] == "logout"
    assert connect.look(c, cid) == {"opened": 0, "found": 0}
    (secret,), = c.db.q("SELECT secret FROM connections")
    assert b"app-pw" not in bytes(secret)
    connect.route(c, c.asha, "POST", [cid, "remove"], dict)
    assert not c.db.q("SELECT 1 FROM connections")               # nothing to give back: the password is deleted at once


def test_a_mailbox_that_was_numbered_anew_starts_from_now(c, box):
    cid = connect.connect_mailbox(c, c.asha, "asha@example.org", "app-pw")["id"]
    box.validity = 8
    assert connect.look(c, cid) == {"opened": 0, "found": 0}
    box.mail[5] = message(to="x@rival.example", text=PLAN)
    assert connect.look(c, cid)["found"] == 1


@pytest.mark.parametrize("address,password,why", [
    ("asha@gmail.com", "app-pw", "private account"), ("asha@example.org", "wrong", "refused"), ("a\r\nA1 NOOP\r\n@example.org", "app-pw", "not a mail address"),
    ("asha@example.org", "app-pw\r\nA2 NOOP", "plain letters"), ("asha@example.org", "", "plain letters"), ("asha@example.org", "pässwort", "plain letters")])
def test_a_mailbox_that_is_refused_is_not_kept(c, box, address, password, why):
    with pytest.raises(CentralError, match=why):
        connect.route(c, c.asha, "POST", ["mailbox"], lambda: {"address": address, "password": password})
    assert not c.db.q("SELECT 1 FROM connections")


# --- settings and HTTP ----------------------------------------------------------------------------------
def test_settings(c):
    connect.from_env(c, {"LEAKTRACE_GOOGLE_CLIENT_ID": "a", "LEAKTRACE_GOOGLE_CLIENT_SECRET": "b", "LEAKTRACE_CONSOLE_URL": "https://lt.example.org/", "LEAKTRACE_IMAP_HOST": "imap.example.org:993"})
    assert (c.google, c.console_url, c.imap_host) == (("a", "b"), "https://lt.example.org", "imap.example.org:993")
    for bad in ({"LEAKTRACE_GOOGLE_CLIENT_ID": "a"}, {"LEAKTRACE_CONSOLE_URL": "http://lt.example.org"}, {"LEAKTRACE_IMAP_HOST": "a b"}):
        with pytest.raises(ValueError):
            connect.from_env(c, bad)


def test_over_http(c):
    with serve(c) as url:
        tok = {a: c.issue_user_token(a) for a in (c.asha, c.ben)}
        assert http(url, "", "GET", "/connections")[0] == 401
        s, got = http(url, tok[c.asha], "GET", "/connections")
        assert s == 200 and got["on"] == ["mail", "drive"] and got["google"] and "return_address" not in got
        s, got = http(url, tok[c.asha], "POST", "/connections/google", {"parts": ["mail", "drive"]})
        state = parse_qs(urlsplit(got["url"]).query)["state"][0]
        s, got = http(url, tok[c.asha], "POST", "/connections/google/finish", {"code": "x", "state": state})
        assert s == 200
        cid = got["id"]
        assert http(url, tok[c.ben], "POST", f"/connections/{cid}/remove", {})[0] == 400
        assert http(url, ADMIN, "POST", "/connections/google", {"parts": ["mail"]})[0] == 404        # the administrator cannot connect for others
        s, got = http(url, ADMIN, "GET", "/connections")
        assert got["connections"][0]["name"] == "Asha" and got["return_address"] == "http://127.0.0.1:8750/"
        assert http(url, tok[c.asha], "POST", f"/connections/{cid}/remove", {}) == (200, {"done": True})
        assert http(url, tok[c.asha], "GET", "/connections")[1]["connections"] == []


def test_the_background_work_looks_and_gives_back(c):
    import time
    cid = connected(c, parts=["mail"])
    c.g.send(to="x@rival.example", text=PLAN)
    connect.keep(c, every=.05)
    end = time.monotonic() + 20
    while not events(c, *FOUND) and time.monotonic() < end:
        time.sleep(.05)
    connect.route(c, c.asha, "POST", [cid, "remove"], dict)
    while not c.g.revoked and time.monotonic() < end:
        time.sleep(.05)
    assert events(c, *FOUND) and c.g.revoked == ["refresh-1"]
