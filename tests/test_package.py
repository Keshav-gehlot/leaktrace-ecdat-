"""Evidence packages: somebody without the server and its database can check them, and every change shows."""
import base64
import hashlib
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from test_central import ADMIN, LOGK, call, dbpath  # noqa: F401
from test_evidence import LATE, NAMES, RENEWER, SOON, day
from test_leakwatch import synthetic_doc
from test_privacy import POLICY

from leaktrace import evidence, package, pins, verify, workspaces
from leaktrace.central import Central, CentralError, cosign_remote, enrol_message, make_server
from leaktrace.cli import main
from leaktrace.pqcore import MLDSASigner, Recipient
from leaktrace.receipts import acknowledge, key_id
from leaktrace.verify import FAILED, OPEN, PASSED
from leaktrace.witness import Witness

DIST, OTHER = MLDSASigner(), MLDSASigner()
SIGN, BOX = MLDSASigner(), Recipient()
NAME = {n: i for i, n in enumerate(("parts", "keys", "log", "witnesses", "server", "person", "bound", "renewed", "outside", "copies"))}


class Store:
    """An outside store with a clock of its own."""
    name = "Outside"

    def __init__(self, clock):
        self.rows, self.clock = {}, clock

    def exchange(self, log, length, value):
        self.rows.setdefault((log, length), {"length": length, "value": value, "held_since": int(self.clock())})
        return self.read(log)

    def read(self, log):
        return [r for (x, _), r in self.rows.items() if x == log]


class Site:
    def __init__(self, path):
        self.now = [day("2027-01-09")]
        self.c = c = Central(path, clock=lambda: self.now[0], distributor=DIST, log_signer=LOGK, master_key=b"m" * 32, renewer=RENEWER)
        self.store = Store(c.clock)
        c.stores = [self.store]
        c.set_policy(POLICY)
        self.asha, self.ben = c.create_account("Asha", "finance"), c.create_account("Ben", "finance")
        self.soc = c.create_account("Sam", "soc")
        c.enrol_keys(self.asha, SIGN.alg, SIGN.public_key(), BOX.alg, BOX.public_key(), SIGN.sign(enrol_message(SIGN.alg, SIGN.public_key(), BOX.alg, BOX.public_key())))
        self.body = synthetic_doc(1).encode()
        c.register_document("PLAN", "The plan", synthetic_doc(1), ["finance"], self.body, "plan.txt")
        c.register_document("LIST", "The list", synthetic_doc(2), ["finance"])
        ack = acknowledge(SIGN, b"PLAN", b"s1", int(c.clock()), key_id(DIST.alg, DIST.public_key()), BOX.alg, BOX.public_key())
        self.signed = c.record_release("PLAN", self.asha, "s1", int(c.clock()), ack, SIGN.public_key()).log_index
        self.plain = c.record_release("PLAN", self.ben, "s2").log_index
        c.record_release("LIST", self.ben, "s3")
        self.keys = [MLDSASigner(), MLDSASigner()]
        for i, k in enumerate(self.keys):
            c.add_witness(k.alg, k.public_key(), f"w{i}")
        self.witnesses = [Witness(k, LOGK.public_key()) for k in self.keys]
        self.trust = c.trust() | {"people": {key_id(SIGN.alg, SIGN.public_key()).hex(): "Asha"}}

    def finding(self, doc="PLAN", person=None):
        return self.c._tx(lambda: self.c._event("finding.device", {"sha384": "ab" * 48, "containment": 0.9, "path": "Downloads/plan.txt", "seen_at": 1}, account_id=person, doc_id=doc))

    def cosign(self):
        for w in self.witnesses:
            cosign_remote("", w, lambda m, p, b: self.api(m, p, b))

    def api(self, method, path, body):
        from leaktrace.central import cosig_from, cosig_json, sth_json
        if path == "/log/head":
            sth = self.c.head()
            return {"sth": sth_json(sth), "cosignatures": [cosig_json(x) for x in self.c.cosignatures(sth.tree_size)]}
        if path == "/log/cosign":
            return self.c.add_cosignature(body["tree_size"], cosig_from(body["cosignature"]))
        q = dict(x.split("=") for x in path.split("?")[1].split("&"))
        return {"proof": [p.hex() for p in self.c.log.consistency_proof(int(q["first"]), int(q["second"]))]}

    def ready(self):
        """The state of the log is signed by both witnesses and held outside."""
        self.cosign()
        pins.exchange(self.c)

    def make(self, **what):
        return base64.b64decode(package.make(self.c, 2, **what)["content_b64"])

    def pins(self):
        return pins.fetch([self.store], key_id(LOGK.alg, LOGK.public_key()).hex())


@pytest.fixture
def site(dbpath):  # noqa: F811
    return Site(dbpath)


def results(data, site, **more):
    r = verify.check(data, **{"trust": site.trust, "pins": site.pins(), "k": 2, "now": site.now[0]} | more)
    return [p["result"] for p in r["checks"]], r


def change(data, fix=True, **parts):
    """The package with changed parts. `fix`: the list of parts is made to fit again, as somebody who cheats would do."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        all_ = {n: z.read(n) for n in z.namelist()}
    for name, fn in parts.items():
        n = {"entries": "entries.jsonl", "head": "log/head.json", "chain": "log/chain.json", "keys": "keys.json", "policy": "inventory/policy.json",
             "links": "renewals/links.json", "extra": "copies/other.txt"}[name]
        new = fn(all_.get(n, b""))
        all_[n] = new
        if new is None:
            del all_[n]
    if fix:
        m = json.loads(all_["manifest.json"])
        m["parts"] = {n: hashlib.sha384(b).hexdigest() for n, b in all_.items() if n != "manifest.json"}
        all_["manifest.json"] = json.dumps(m).encode()
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w") as z:
        for n, b in all_.items():
            z.writestr(n, b)
    return f.getvalue()


def lines(fn):
    """Changes the entries: fn gets each one and returns it, another one, or None to leave it out."""
    return lambda b: b"\n".join(json.dumps(x).encode() for x in (fn(json.loads(line)) for line in b.splitlines()) if x)


def test_a_package_is_checked_without_the_server(site):
    f = site.finding(person=site.ben)
    site.c.soc_case(site.soc, f, "investigating", "asked Ben")
    site.ready()
    data = site.make(finding=f)
    got, r = results(data, site)
    assert got == [PASSED, PASSED, PASSED, PASSED, PASSED, OPEN, PASSED, OPEN, PASSED, OPEN]
    assert "the person did not sign" in r["checks"][NAME["person"]]["why"] and "no end dates" in r["checks"][NAME["renewed"]]["why"]
    assert [(x["to"], x["signed"]) for x in r["releases"]] == [(f"Asha (person {site.asha})", "signed with a key you compared"), (f"Ben (person {site.ben})", "not signed by the person")]
    assert r["findings"][0]["place"] == "Downloads/plan.txt" and r["last"] == "This shows who received the document. It does not show who leaked it."
    assert r["documents"] == [{"entry": r["documents"][0]["entry"], "document": "PLAN", "title": "The plan", "sha384": hashlib.sha384(site.body).hexdigest()}]
    assert verify.text(r).splitlines()[-1] == r["last"] and "genuine" not in verify.text(r)
    # for one person who signed, every point that can be checked passes
    got, r = results(site.make(doc="PLAN", person=site.asha), site)
    assert got == [PASSED] * 7 + [OPEN, PASSED, OPEN] and len(r["releases"]) == 1
    assert r["left_out"] == ["1 copy of the document handed to 1 other person"]


def test_the_check_needs_neither_the_server_s_program_nor_its_database(site, tmp_path):
    site.ready()
    (tmp_path / "p.ltp").write_bytes(site.make(doc="PLAN"))
    (tmp_path / "t.json").write_text(json.dumps(site.trust))
    code = """
import json, sys
class No:
    def find_spec(self, name, path=None, target=None):
        if name in ("leaktrace.central", "leaktrace.package", "leaktrace.workspaces", "sqlite3", "_sqlite3", "psycopg", "socket", "_socket"):
            raise ImportError(name)
sys.meta_path.insert(0, No())
from leaktrace import verify
r = verify.check(open(sys.argv[1], "rb").read(), json.load(open(sys.argv[2])), None, 2)
print(json.dumps([p["result"] for p in r["checks"]]))
"""
    out = subprocess.run([sys.executable, "-c", code, str(tmp_path / "p.ltp"), str(tmp_path / "t.json")], capture_output=True, text=True,
                         env={"PYTHONPATH": str(Path(verify.__file__).parents[1]), "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")})
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [PASSED, PASSED, PASSED, PASSED, PASSED, OPEN, PASSED, OPEN, OPEN, OPEN]


def other_person(site):
    return lambda e: e | {"account_id": site.ben} if e["kind"] == "release.person" and e["account_id"] == site.asha else e


def receipt_signed_again(e):
    from dataclasses import replace
    from leaktrace.wire import receipt_from, receipt_json
    if e["kind"] != "document.released":
        return e
    r = receipt_from(e["detail"]["receipt"])
    r = replace(r, key_id=key_id(OTHER.alg, OTHER.public_key()))
    return e | {"detail": {"receipt": receipt_json(replace(r, signature=OTHER.sign(r.body())))}}


@pytest.mark.parametrize("what, point, parts", [
    ("a part changed", "parts", {"entries": lambda b: b + b"\n"}),
    ("a part added", "parts", {"extra": lambda b: b"x"}),
    ("a part taken out", "parts", {"chain": lambda b: None}),
])
def test_a_changed_part_shows_in_the_list_of_parts(site, what, point, parts):
    site.ready()
    got, r = results(change(site.make(doc="PLAN"), fix=False, **parts), site)
    assert got[NAME[point]] == FAILED, what


def test_changes_with_a_new_list_of_parts_are_named(site):
    site.ready()
    data = site.make(doc="PLAN")

    def failed(**parts):
        return {n for n, i in NAME.items() if results(change(data, **parts), site)[0][i] == FAILED}
    assert failed() == set()
    # an entry that says something else is not in the log, and then counts for nothing
    assert failed(entries=lines(other_person(site))) == {"log", "person"}
    assert failed(entries=lines(lambda e: e | {"detail": e["detail"] | {"title": "Other"}} if e["kind"] == "document.registered" else e)) == {"log"}
    assert failed(entries=lines(receipt_signed_again)) == {"log"}
    assert failed(entries=lambda b: b + b.splitlines()[0]) == {"log"}
    # the state of the log
    assert "log" in failed(head=lambda b: json.dumps(json.loads(b) | {"sth": json.loads(b)["sth"] | {"root": "00" * 48}}).encode())
    assert failed(head=lambda b: json.dumps(json.loads(b) | {"cosignatures": json.loads(b)["cosignatures"][:1]}).encode()) == {"witnesses"}
    assert failed(head=lambda b: json.dumps(json.loads(b) | {"cosignatures": json.loads(b)["cosignatures"][:1] * 2}).encode()) == {"witnesses"}
    # keys put into the package do not help
    keys = lambda b: json.dumps(json.loads(b) | {"distributor": {"alg": OTHER.alg, "public_key": OTHER.public_key().hex()}}).encode()     # noqa: E731
    assert failed(keys=keys) == {"keys"}
    # another history of the log
    assert failed(chain=lambda b: json.dumps(json.loads(b) | {"digests": ["11" * 48] + json.loads(b)["digests"][1:]}).encode()) == {"outside"}
    # what is missing is not checked, never passed
    got, _ = results(change(data, entries=lines(lambda e: None if e["kind"] == "release.person" else e)), site)
    assert got[NAME["bound"]] == OPEN and got[NAME["log"]] == PASSED and got[NAME["person"]] == FAILED
    got, _ = results(change(data, entries=lines(lambda e: None if e["kind"] == "document.released" else e)), site)
    assert got[NAME["server"]] == got[NAME["person"]] == got[NAME["bound"]] == OPEN


def test_nothing_counts_that_the_person_who_checks_did_not_bring(site):
    site.ready()
    data = site.make(doc="PLAN", person=site.asha)
    got, _ = results(data, site, trust={})
    assert PASSED not in got[1:]
    stranger = {"alg": OTHER.alg, "public_key": OTHER.public_key().hex()}
    got, _ = results(data, site, trust=site.trust | {"log": stranger})
    assert got[NAME["keys"]] == got[NAME["log"]] == got[NAME["witnesses"]] == FAILED and got[NAME["server"]] == OPEN
    got, _ = results(data, site, trust=site.trust | {"distributor": stranger})
    assert got[NAME["server"]] == FAILED
    # one witness you know is not two
    got, r = results(data, site, trust=site.trust | {"witnesses": site.trust["witnesses"][:1]})
    assert got[NAME["witnesses"]] == FAILED and "1 of the 1" in r["checks"][NAME["witnesses"]]["why"]
    # a key nobody compared with the person is said to be that, with its number
    got, r = results(data, site, trust={x: y for x, y in site.trust.items() if x != "people"})
    assert got[NAME["person"]] == OPEN and verify.number(key_id(SIGN.alg, SIGN.public_key()).hex()) in r["checks"][NAME["person"]]["why"]
    with pytest.raises(ValueError):
        verify.check(data, site.trust, None, 0)


def test_a_signature_with_somebody_elses_key_is_not_the_person_s(site):
    """The server moves a release: it writes Ben into the log for a copy that Asha signed for."""
    c = site.c
    ack = acknowledge(SIGN, b"PLAN", b"s9", int(c.clock()), key_id(DIST.alg, DIST.public_key()), BOX.alg, BOX.public_key())
    c.record_release("PLAN", site.ben, "s9", int(c.clock()), ack, SIGN.public_key())
    site.ready()
    got, r = results(site.make(doc="PLAN"), site)
    assert got[NAME["person"]] == FAILED and r["releases"][-1]["signed"] == "SIGNATURE WRONG"


def test_witnesses_and_stores_are_asked_for_the_right_state(site):
    data = site.make(doc="PLAN")                    # nobody signed yet
    got, r = results(data, site)
    assert got[NAME["log"]] == PASSED and got[NAME["witnesses"]] == FAILED and got[NAME["outside"]] == OPEN
    site.ready()
    f = site.finding()                              # newer than what the witnesses signed
    got, _ = results(site.make(finding=f), site)
    assert got[NAME["witnesses"]] == FAILED and got[NAME["log"]] == got[NAME["outside"]] == PASSED
    site.ready()
    got, r = results(site.make(finding=f), site)
    assert got[NAME["witnesses"]] == got[NAME["outside"]] == PASSED and "09 Jan 2027" in r["checks"][NAME["outside"]]["why"]
    other = [p | {"log": "00" * 48} for p in site.pins()]
    assert results(site.make(finding=f), site, pins=other)[0][NAME["outside"]] == results(site.make(finding=f), site, pins=None)[0][NAME["outside"]] == OPEN


def test_renewals_are_checked_against_dates(site):
    c = site.c
    evidence.configure(c, SOON)
    site.now[0] = day("2029-06-01")
    evidence.renew(c, 365)
    late = c.record_release("PLAN", site.asha, "after").log_index
    site.ready()
    data = site.make(doc="PLAN")
    got, r = results(data, site)
    assert got[NAME["renewed"]] == PASSED and "2 of 3 receipts" in r["checks"][NAME["renewed"]]["why"]
    site.now[0] = day("2031-01-01")                 # the signature's end is over: the renewed ones hold, the new one does not
    got, r = results(data, site)
    assert got[NAME["renewed"]] == FAILED and f"entry {late}:" in r["checks"][NAME["renewed"]]["why"] and f"entry {site.signed}:" not in r["checks"][NAME["renewed"]]["why"]
    assert results(data, site, dates=LATE)[0][NAME["renewed"]] == PASSED            # with dates of one's own
    site.now[0] = day("2029-06-02")
    # other dates in the package are not the ones in the log; without the renewals the receipts are only what they were
    policy = lambda b: json.dumps(json.loads(b) | {"dates": {n: "2090-01-01" for n in NAMES}}, sort_keys=True).encode()      # noqa: E731
    assert results(change(data, policy=policy), site)[0][NAME["renewed"]] == FAILED
    moved = lambda b: json.dumps({i: [x | {"created": x["created"] + 1} for x in v] for i, v in json.loads(b).items()}).encode()     # noqa: E731
    assert results(change(data, links=moved), site)[0][NAME["renewed"]] == FAILED
    assert results(data, site, trust={x: y for x, y in site.trust.items() if x != "renewal"})[0][NAME["renewed"]] == OPEN


def test_the_found_copy_goes_in_and_is_compared(site):
    c = site.c
    page = b"<p>found</p>"
    sha = hashlib.sha384(page).hexdigest()
    f = c._tx(lambda: c._event("finding.public", {"sha384": sha, "containment": 1.0, "source": "https://example.org/a", "seen_at": 1}, doc_id="PLAN"))
    from leaktrace.wire import _seal
    aad = f"leaktrace/web-copy/{f}".encode()
    c.db.q("INSERT INTO web_copies(idx, url, kind, wrapped_key, ciphertext) VALUES (?,?,?,?,?)", (f, "https://example.org/a", "text/html", _seal(c.master_key, b"k" * 32, aad), _seal(b"k" * 32, page, aad)))
    site.ready()
    data = site.make(finding=f, copy=True, by=site.soc)
    assert results(data, site)[0][NAME["copies"]] == PASSED
    assert results(change(data, extra=lambda b: b"another"), site)[0][NAME["copies"]] == FAILED
    kinds = [k for (k,) in c.db.q("SELECT kind FROM events WHERE account_id=? ORDER BY idx", (site.soc,))]
    assert kinds[-2:] == ["web.copy_opened", "package.made"]
    assert results(site.make(finding=f), site)[0][NAME["copies"]] == OPEN


def test_making_one_is_logged_and_only_for_something(site):
    c = site.c
    f = site.finding()
    got = package.make(c, 2, finding=f, by=site.soc)
    [(who, doc, det)] = c.db.q("SELECT account_id, doc_id, detail FROM events WHERE kind='package.made'")
    assert (who, doc) == (site.soc, "PLAN") and json.loads(det)["sha384"] == got["sha384"] == hashlib.sha384(base64.b64decode(got["content_b64"])).hexdigest()
    shown = next(r for r in workspaces.records(c, 2)["records"] if r["id"] == got["log_index"])
    assert c.verify_log() and shown["category"] == "access" and shown["name"] == "Sam"
    for wrong in ({}, {"finding": site.signed}, {"finding": 10_000}, {"doc": "NONE"}):
        with pytest.raises(CentralError):
            package.make(c, 2, **wrong)
    later = c.record_release("PLAN", site.ben, "later").log_index
    r = verify.check(site.make(finding=f), site.trust, None, 2)
    assert later not in [x["entry"] for x in r["releases"]] and any("after the finding" in x for x in r["left_out"])


def test_erased_records_are_left_out_and_counted(site):
    site.c.erase_account(site.ben, now=True)
    r = verify.check(site.make(doc="PLAN"), site.trust, None, 2)
    assert [x["entry"] for x in r["releases"]] == [site.signed] and any("erased" in x for x in r["left_out"])


def test_a_package_for_one_person_opens_with_that_person_s_key_only(site):
    data = site.make(doc="PLAN", to=site.asha)
    assert b"PLAN" not in data and b"Asha" not in data
    with pytest.raises(verify.NotAPackage, match="encrypted"):
        verify.check(data, site.trust, None, 2)
    assert verify.check(verify.unseal(data, BOX), site.trust, None, 2)["checks"][NAME["log"]]["result"] == PASSED
    for bad in (data[:-1] + bytes([data[-1] ^ 1]), data[:20], data[:8] + b"\xff" + data[9:]):
        with pytest.raises(verify.NotAPackage):
            verify.unseal(bad, BOX)
    with pytest.raises(verify.NotAPackage):
        verify.unseal(data, Recipient())
    with pytest.raises(CentralError, match="no keys"):
        site.make(doc="PLAN", to=site.ben)


def test_hostile_files_end_in_a_plain_answer(site, monkeypatch):
    good = site.make(doc="PLAN")
    monkeypatch.setattr(verify, "MAX_PART", 1 << 20)
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", b"0" * (5 << 20))
    many = io.BytesIO()
    with zipfile.ZipFile(many, "w") as z:
        for i in range(70):
            z.writestr(f"p{i}", b"")
    twice = io.BytesIO()
    with zipfile.ZipFile(twice, "w") as z:
        z.writestr("a", b"1")
        with pytest.warns(UserWarning):
            z.writestr("a", b"2")
    for data in (b"", b"PK", good[:500], bomb.getvalue(), many.getvalue(), twice.getvalue(), verify.SEALED):
        with pytest.raises(verify.NotAPackage):
            verify.check(data, site.trust, None, 2)
    # parts of the wrong shape fail their point; nothing breaks off
    for junk in (b"", b"[]", b"{}", b"null", b'{"sth": 5}', b"[" * 100_000, b"\xff\xfe"):
        for part in ("entries", "head", "chain", "keys", "policy", "links"):
            r = verify.check(change(good, **{part: lambda b, j=junk: j}), site.trust, site.pins(), 2)
            assert len(r["checks"]) == 10 and verify.text(r)
    row = {"idx": 0, "kind": "\x1b[2Jx", "proof": [], "detail": {}, "salt": "", "at": 1, "account_id": None, "device_id": None, "doc_id": None}
    for e in (row, row | {"idx": "\x1b[31m9"}, row | {"detail": 7}, row | {"idx": 10**30}, [], 5):
        assert "\x1b" not in verify.text(verify.check(change(good, entries=lambda b, e=e: json.dumps(e).encode()), site.trust, None, 2))


def test_over_the_network_and_on_the_command_line(site, tmp_path, monkeypatch, capsys):
    from leaktrace.fetch import my_keys
    c = site.c
    srv = make_server(c, ADMIN, port=0, k=2)
    __import__("threading").Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        soc, asha = c.issue_user_token(site.soc), c.issue_user_token(site.asha)
        for a in (site.soc, site.asha):
            c.answer_notice(a, None, c.notice(a)["version"], "agreed")
        f = site.finding(person=site.ben)
        site.ready()
        assert call(url, "/forensics/package", asha, "POST", {"finding": f})[0] == 403
        assert call(url, "/forensics/package", None, "POST", {"finding": f})[0] == 401
        assert call(url, "/forensics/package", soc, "POST", {"finding": 99999})[0] == 400
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("LEAKTRACE_TOKEN", soc)
        assert main(["trust", "--server", url]) == 0
        assert main(["package", "--server", url, "--finding", str(f)]) == 0
        file = tmp_path / f"finding-{f}.ltp"
        (tmp_path / "pins.json").write_text(json.dumps(site.pins()))
        assert main(["verify", "--package", str(file), "--pins", "pins.json", "--k", "2"]) == 0
        out = capsys.readouterr().out
        assert "PASSED       4. Enough witnesses signed the log" in out and "NOT CHECKED  6." in out and out.rstrip().endswith("It does not show who leaked it.")
        assert main(["verify", "--package", str(file), "--k", "3", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["checks"][NAME["witnesses"]]["result"] == FAILED
        (tmp_path / "x.ltp").write_bytes(b"x")
        assert main(["verify", "--package", "x.ltp", "--k", "2"]) == 2
        with pytest.raises(SystemExit, match="exists already"):
            main(["package", "--server", url, "--finding", str(f)])
        # encrypted to the analyst's own key, on the analyst's own computer
        sign, box = my_keys(tmp_path / "mine", make=True)
        c.enrol_keys(site.soc, sign.alg, sign.public_key(), box.alg, box.public_key(), sign.sign(enrol_message(sign.alg, sign.public_key(), box.alg, box.public_key())))
        assert main(["package", "--server", url, "--doc", "PLAN", "--to", str(site.soc), "--out", "mine.ltp"]) == 0
        assert main(["verify", "--package", "mine.ltp", "--k", "2"]) == 2
        assert main(["verify", "--package", "mine.ltp", "--keys", "mine", "--k", "2"]) in (0, 1)
        # the trust file keeps what was added by hand, and still refuses another key
        t = json.loads((tmp_path / "trust.json").read_text())
        (tmp_path / "trust.json").write_text(json.dumps({x: y for x, y in t.items() if x != "renewal"} | {"people": {"ab": "Asha"}}))
        assert main(["trust", "--server", url]) == 0
        t = json.loads((tmp_path / "trust.json").read_text())
        assert t["people"] == {"ab": "Asha"} and t["renewal"]["alg"] == RENEWER.alg
        (tmp_path / "trust.json").write_text(json.dumps(t | {"log": {"alg": OTHER.alg, "public_key": OTHER.public_key().hex()}}))
        assert main(["trust", "--server", url]) == 1
    finally:
        srv.shutdown()


def test_pins_are_read_without_writing(site, tmp_path, monkeypatch, capsys):
    site.ready()
    monkeypatch.chdir(tmp_path)
    (tmp_path / "trust.json").write_text(json.dumps(site.trust))
    with pytest.raises(SystemExit, match="LEAKTRACE_"):
        monkeypatch.delenv("LEAKTRACE_CLOUDFLARE_D1", raising=False)
        monkeypatch.delenv("LEAKTRACE_MONGODB", raising=False)
        main(["pins"])
    asked = []
    d1 = pins.CloudflareD1("acc/db", "t", lambda url, body, headers: asked.append(json.loads(body)) or json.dumps(
        {"success": True, "result": [{"results": [{"length": 1, "value": "aa", "held_since": 5}]}]}).encode())
    monkeypatch.setattr(pins, "from_env", lambda env: [d1])
    assert main(["pins"]) == 0
    assert [a["sql"] for a in asked] == [pins.D1_GET]
    assert json.loads((tmp_path / "pins.json").read_text()) == [{"store": "Cloudflare D1", "log": key_id(LOGK.alg, LOGK.public_key()).hex(), "length": 1, "value": "aa", "held_since": 5}]
