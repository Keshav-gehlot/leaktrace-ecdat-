"""Getting a found copy removed: the request, the proof a site can check itself, and the search for more copies."""
import base64
import copy
import io
import json
import threading
import time
import zipfile

import pytest

from leaktrace import notice, package, takedown, webwatch
from leaktrace.central import Central, CentralError, cosign_remote, make_server
from leaktrace.wire import cosig_from, sth_json
from leaktrace.cli import main
from leaktrace.leakwatch import fingerprint
from leaktrace.merkle import MerkleLog, ProofError, verify_multiproof
from leaktrace.notice import FAILED, OPEN, PASSED
from leaktrace.receipts import key_id
from leaktrace.witness import Witness, WitnessError, verify_seen

from test_central import ADMIN, DIST, LOGK, POLICY, W1, W2, agree, call, dbpath  # noqa: F401 (dbpath is a fixture)
from test_leakwatch import synthetic_doc
from test_webwatch import FakeWeb, page

PLACE = "https://forum.example/thread"
DOC = synthetic_doc(1, 1500)
GIVEN = {"law": "eu", "name": "Asha Rao", "organisation": "Example Org", "email": "legal@example.org", "address": "1 Example Road",
         "work": "An internal plan", "why": "It is a trade secret and was published without permission.", "statements": True}


class Site:
    def __init__(self, path):
        self.now = [1_800_000_000]
        self.c = c = Central(path, clock=lambda: self.now[0], distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
        c.set_policy(POLICY)
        c.register_document("PLAN", "The secret title", DOC, content=DOC.encode(), filename="plan.txt")
        c.register_document("LIST", "Another", synthetic_doc(2, 600))
        takedown.commit(c)
        self.witnesses = [Witness(k, LOGK.public_key()) for k in (W1, W2)]
        for i, k in enumerate((W1, W2)):
            c.add_witness(k.alg, k.public_key(), f"w{i}")
        self.web = FakeWeb({})
        self.watch = webwatch.add(c, {"kind": "page", "address": PLACE, "terms_checked": True})

    def cosign(self):
        def http(method, path, body):
            if path == "/log/head":
                return {"sth": sth_json(self.c.head())}
            if path.startswith("/log/consistency"):
                a, b = (int(x.split("=")[1]) for x in path.split("?")[1].split("&"))
                return {"proof": [p.hex() for p in self.c.log.consistency_proof(a, b)]}
            self.c.add_cosignature(body["tree_size"], cosig_from(body["cosignature"]), body["seen"])
        for w in self.witnesses:
            cosign_remote("", w, http)

    def leak(self, *body):
        self.web.pages[PLACE] = page(*body) if body else (404, "")
        webwatch.visit(self.c, self.watch, self.web.visitor())
        return max((p["finding"] for p in takedown.places(self.c)), default=None)


@pytest.fixture
def site(dbpath):  # noqa: F811
    return Site(dbpath)


def results(proof, texts, trust, **more):
    return {p["name"]: p["result"] for p in notice.check(proof, texts, trust, **more)["points"]}


# --- one proof for many leaves ---
@pytest.mark.parametrize("size", [1, 2, 3, 7, 8, 13])
def test_one_proof_shows_any_choice_of_leaves(size):
    log = MerkleLog()
    for i in range(size):
        log.append(bytes([i]))
    for chosen in range(1, 1 << size, 1 if size < 9 else 37):
        want = [i for i in range(size) if chosen >> i & 1]
        proof, leaves = log.multiproof(want), {i: log.leaves[i] for i in want}
        assert verify_multiproof(leaves, size, proof, log.root())
        assert not verify_multiproof(leaves, size, proof + [bytes(48)], log.root())
        assert not verify_multiproof(leaves | {want[0]: bytes(48)}, size, proof, log.root())
        if proof:
            assert not verify_multiproof(leaves, size, proof[:-1], log.root())
    for bad in ([], [size], [-1]):
        with pytest.raises(ProofError):
            log.multiproof(bad)
    assert not verify_multiproof({}, size, [], log.root()) and not verify_multiproof({size: b""}, size, [], log.root())


# --- the witness's own time ---
def test_a_witness_says_when_it_saw_the_log(site):
    c = site.c
    site.cosign()
    [raw] = [json.loads(x) for (x,) in c.db.q("SELECT cosig FROM cosignatures WHERE key_id=?", (next(iter(c.witness_keys())).hex(),))]
    w, sth = next(w for w in site.witnesses if raw["key_id"] == key_id(w.signer.alg, w.signer.public_key()).hex()), c.head()
    kid, key = bytes.fromhex(raw["key_id"]), (w.signer.alg, w.signer.public_key())
    at, signature = raw["seen"]["at"], bytes.fromhex(raw["seen"]["signature"])
    assert abs(at - time.time()) < 60 and verify_seen(sth, key, kid, at, signature)
    assert not verify_seen(sth, key, kid, at - 1, signature) and not verify_seen(sth, key, kid, -1, signature)
    with pytest.raises(CentralError, match="time"):
        c.add_cosignature(sth.tree_size, w._signed(sth), {"at": at - 86400, "signature": signature.hex()})
    c.create_account("Ben")
    with pytest.raises(WitnessError):
        w.seen(c.head(), at)
    assert c.cosignatures(sth.tree_size)            # read as before


# --- the proof ---
def test_a_site_can_check_that_the_text_was_registered_before(site):
    site.cosign()
    n = site.leak("<nav>" + synthetic_doc(9, 300) + "</nav>", DOC[2000:6000])
    got = takedown.notice(site.c, n, GIVEN, 2)
    proof, trust, web = notice.load(got["proof"].encode()), site.c.trust(), [site.web.pages[PLACE][1]]
    texts = [t for t, _ in webwatch.texts(webwatch.Reply(200, web[0].encode()))[0]]
    all_ = {"Registration", "Log", "Witnesses", "Page", "Date"}
    assert results(proof, texts, trust, k=2, uploaded=time.time() + 60) == dict.fromkeys(all_, PASSED)
    assert results(proof, texts, trust, k=2) == dict.fromkeys(all_, PASSED) | {"Date": OPEN}
    assert results(proof, texts, trust, k=2, uploaded=time.time() - 86400)["Date"] == FAILED          # the page was there first
    assert results(proof, [synthetic_doc(9, 900)], trust, k=2)["Page"] == FAILED                         # another page
    assert results(proof, None, trust, k=2)["Page"] == OPEN and results(proof, [], trust, k=2)["Page"] == FAILED
    r = results(proof, texts, None)
    assert (r["Registration"], r["Log"], r["Witnesses"], r["Date"]) == (PASSED, OPEN, OPEN, OPEN)
    other = trust | {"log": {"alg": DIST.alg, "public_key": DIST.public_key().hex()}}
    r = results(proof, texts, other)
    assert (r["Log"], r["Witnesses"], r["Date"]) == (FAILED, FAILED, OPEN)
    assert results(proof, texts, trust, k=3)["Witnesses"] == FAILED


def test_the_proof_shows_nothing_but_what_is_on_the_page(site):
    site.cosign()
    n = site.leak(DOC[2000:6000])
    data = takedown.proof(site.c, n)[0].decode()
    proof = json.loads(data)
    on_page = fingerprint(DOC[2000:6000])
    assert {int(p, 16) for _, p, _ in proof["opened"]} <= on_page
    hidden = fingerprint(DOC) - on_page
    assert hidden and not any(f"{p:016x}" in data for p in hidden)
    for secret in ("PLAN", "secret title", "LIST", "account_id", PLACE):
        assert secret not in data
    # a guess at hidden text cannot be tested: with the salt of another fingerprint it gives none of the hashes shown
    from leaktrace.merkle import DEFAULT_HASHER
    salts = [bytes.fromhex(s) for _, _, s in proof["opened"]][:20]
    assert not {DEFAULT_HASHER(b"\0" + notice.leaf(p, s)).hex() for p in list(hidden)[:50] for s in salts} & set(proof["path"])


def test_every_change_to_a_proof_is_noticed(site):
    site.cosign()
    n = site.leak(DOC[2000:6000])
    proof, trust, texts = json.loads(takedown.proof(site.c, n)[0]), site.c.trust(), [DOC[2000:6000]]
    assert results(proof, texts, trust)["Registration"] == PASSED

    def changed(change):
        p = copy.deepcopy(proof)
        change(p)
        return results(p, texts, trust)
    for change in (lambda p: p["entry"].update(at=p["entry"]["at"] - 86400), lambda p: p["entry"]["detail"].update(count=p["entry"]["detail"]["count"] + 1),
                   lambda p: p["entry"]["detail"].update(k=9), lambda p: p["opened"][0].__setitem__(1, "00" * 8), lambda p: p["opened"].append(p["opened"][0]),
                   lambda p: p["path"].pop(), lambda p: p["entry"].update(idx=0), lambda p: p.update(format="x"), lambda p: p.pop("head"),
                   lambda p: p["opened"][0].__setitem__(2, "00"), lambda p: p.update(opened=[]), lambda p: p["entry"]["detail"].update(count=10 ** 30)):
        assert changed(change)["Registration"] == FAILED
    r = changed(lambda p: p["head"].update(timestamp=1))
    assert r["Log"] == r["Witnesses"] == FAILED and r["Date"] == OPEN
    for x in ("[]", "{", "x" * 10):
        with pytest.raises(ValueError):
            notice.load(x.encode())
    assert changed(lambda p: [x["seen"].update(at=1) for x in p["cosignatures"]])["Date"] == OPEN      # an earlier time than the witness signed


def test_a_document_as_large_as_a_library_proves_nothing(site, monkeypatch):
    site.cosign()
    n = site.leak(DOC[2000:6000])
    proof, trust = json.loads(takedown.proof(site.c, n)[0]), site.c.trust()
    monkeypatch.setattr(notice, "LARGEST", proof["entry"]["detail"]["count"] - 1)
    r = results(proof, [DOC[2000:6000]], trust, uploaded=time.time() + 60)
    assert r["Registration"] == r["Date"] == OPEN


def test_the_date_is_that_of_the_witnesses_and_one_of_them_cannot_move_it(site):
    """Two of two asked for: the later of both times counts, so one that lies about an early time changes nothing."""
    c = site.c
    sth = c.head()
    early, honest = site.witnesses
    for w, at in ((early, 1000), (honest, 5000)):
        c.add_cosignature(sth.tree_size, w.cosign(sth), {"at": at, "signature": w.seen(sth, at).hex()})
    n = site.leak(DOC[2000:6000])
    proof, texts = json.loads(takedown.proof(c, n, 2)[0]), [DOC[2000:6000]]
    assert results(proof, texts, c.trust(), k=2, uploaded=6000)["Date"] == PASSED
    assert results(proof, texts, c.trust(), k=2, uploaded=4000)["Date"] == FAILED
    assert results(proof, texts, c.trust(), k=1, uploaded=4000)["Date"] == PASSED                     # who asks for one witness trusts that one


def test_no_proof_without_its_basis(site):
    c = site.c
    assert takedown.commit(c) == 0                                  # each document once
    n = site.leak(DOC)
    c.db.q("DELETE FROM web_copies WHERE idx=?", (n,))
    assert takedown.proof(c, n) == (None, "no copy of this page is kept")
    c.db.q("UPDATE documents SET prints=? WHERE doc_id='PLAN'", (json.dumps(sorted(fingerprint(synthetic_doc(3)))),))
    with pytest.raises(CentralError, match="somebody changed them"):
        takedown.proof(c, n)
    c.register_document("NEW", "New", synthetic_doc(4))
    late = c.public_finding({"doc_id": "NEW", "sha384": "ab" * 48, "containment": 0.9, "seen_at": 1, "source": PLACE + "/2"})
    assert "not in the log yet" in takedown.proof(c, late)[1]
    assert takedown.commit(c) == 1 and c.verify_log()
    for wrong in (0, 10 ** 6):
        with pytest.raises(CentralError):
            takedown.proof(c, wrong)


# --- the request ---
@pytest.mark.parametrize("law, says", [
    ("eu", ["2022/2065", "good faith", "accurate and complete", "legal@example.org", PLACE]),
    ("us", ["512(c)(3)", "under penalty of perjury", "not authorized by the copyright owner, its agent, or the law", "1 Example Road", PLACE]),
    ("in", ["rule 75", "twenty-one days", "Not known to us", "section 52", PLACE]),
    ("site", ["confidential", "terms of use", PLACE])])
def test_each_form_holds_what_its_law_asks_for(site, law, says):
    n = site.leak(DOC)
    got = takedown.notice(site.c, n, GIVEN | {"law": law})
    for x in [*says, "Asha Rao", "It does not show who uploaded the page", got["proof_name"]]:
        assert x in got["text"]
    for private in ("PLAN", "secret title"):
        assert private not in got["text"]
    [(detail,)] = site.c.db.q("SELECT detail FROM events WHERE kind='takedown.prepared'")
    assert "Asha" not in detail and "example.org" not in detail and set(json.loads(detail)) == {"finding", "law", "sha384", "proof"}


def test_a_request_needs_a_person_who_stands_by_it(site):
    n = site.leak(DOC)
    for bad, why in (({"statements": False}, "confirm"), ({"statements": "yes"}, "confirm"), ({"law": "moon"}, "law"), ({"name": " "}, "name"),
                     ({"email": ""}, "email"), ({"law": "us", "address": ""}, "address"), ({"why": ""}, "why")):
        with pytest.raises(ValueError, match=why):
            takedown.notice(site.c, n, GIVEN | bad)
    with pytest.raises(ValueError):
        takedown.sent(site.c, n, "  ")
    with pytest.raises(ValueError):
        takedown.close(site.c, n, "won")
    assert not site.c.db.q("SELECT 1 FROM events WHERE kind IN ('takedown.prepared', 'takedown.sent', 'takedown.closed')")


def test_a_copy_is_followed_until_it_is_gone_and_when_it_comes_back(site):
    c = site.c
    state = lambda: [(p["finding"], p["state"]) for p in takedown.places(c)]      # noqa: E731
    n = site.leak(DOC)
    assert state() == [(n, "up")]
    takedown.notice(c, n, GIVEN)
    assert state() == [(n, "prepared")]
    takedown.sent(c, n, "abuse@forum.example")
    [p] = takedown.places(c)
    assert (p["state"], p["to"], p["kept"], p["personal"]) == ("sent", "abuse@forum.example", True, False) and p["checked_at"]
    again = c.public_finding({"doc_id": "PLAN", "sha384": "ab" * 48, "containment": 0.9, "seen_at": 1, "source": PLACE})       # `leaktrace scan` saw it as well
    assert state() == [(n, "sent")]
    takedown.close(c, again, "refused")
    assert state() == [(n, "refused")]
    site.leak()                                                     # the page is gone: seen by the watch, not said by anybody
    assert state() == [(n, "gone")]
    m = site.leak(DOC)
    assert state() == [(m, "up"), (n, "gone")]
    new, old = takedown.places(c)
    assert new["back_from"] == n and old["back_as"] == m
    assert c.verify_log()


def test_requests_are_erased_with_the_keeping_time_and_go_into_the_evidence_package(site):
    c = site.c
    n = site.leak(DOC)
    takedown.notice(c, n, GIVEN)
    takedown.sent(c, n, "abuse@forum.example")
    site.cosign()
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(package.make(c, 2, finding=n)["content_b64"]))) as z:
        kinds = [json.loads(x)["kind"] for x in z.read("entries.jsonl").splitlines()]
    assert {"finding.public", "takedown.prepared", "takedown.sent"} <= set(kinds)
    site.now[0] += 86400 * (c.policy()["keep_days"] + 1)
    c.purge()
    assert not c.db.q("SELECT 1 FROM events WHERE kind IN ('finding.public', 'takedown.prepared', 'takedown.sent') AND erased=0")
    assert takedown.places(c) == [] and c.verify_log()


# --- more copies ---
def test_a_search_uses_only_words_that_are_public_already(site):
    public = DOC[1500:7000]
    n = site.leak("<p>Welcome to this forum, please read the rules before you post anything here today</p>", public)
    found = takedown.phrases(site.c, n)
    assert 3 <= len(found) <= takedown.PHRASES and len(set(found)) == len(found)
    for p in found:
        assert p in public and len(p.split()) == takedown.WORDS and len(p) <= takedown.LONGEST
    first = [public.index(p) for p in found]
    assert first == sorted(first) and first[-1] - first[0] > len(public) / 3         # from all over the text, for copies of a part


def test_addresses_and_numbers_are_not_sent_to_a_search(dbpath):  # noqa: F811
    c = Central(dbpath, distributor=DIST, log_signer=LOGK, master_key=b"m" * 32)
    c.set_policy(POLICY)
    words = synthetic_doc(5, 700).split()
    text = " ".join(f"{w} asha{i}@example.org" if i % 14 == 0 else f"{w} +91 98765 43210" if i % 14 == 7 else w for i, w in enumerate(words))
    c.register_document("DOC", "x", text)
    w = webwatch.add(c, {"kind": "page", "address": PLACE, "terms_checked": True})
    webwatch.visit(c, w, FakeWeb({PLACE: page(text)}).visitor())
    [p] = takedown.places(c)
    for phrase in takedown.phrases(c, p["finding"]):
        assert "@" not in phrase and "98765" not in phrase


def test_only_the_administrator_asks_for_a_removal(site):
    c = site.c
    n = site.leak(DOC)
    srv = make_server(c, ADMIN, k=1)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        soc, person = (c.issue_user_token(c.create_account(name, role)) for name, role in (("Sam", "soc"), ("Ben", "sales")))
        agree(url, soc, person)
        code, r = call(url, "/web", ADMIN)
        assert code == 200 and [p["finding"] for p in r["places"]] == [n]
        assert call(url, "/web", soc)[0] == 200
        for what in ("phrases", "notice", "sent", "closed", "compare"):
            for token in (soc, person):
                assert call(url, f"/web/copies/{n}/{what}", token, "POST", {})[0] == 403
        code, r = call(url, f"/web/copies/{n}/phrases", ADMIN, "POST", {})
        assert code == 200 and r["phrases"] and r["search"] is False
        code, r = call(url, f"/web/copies/{n}/notice", ADMIN, "POST", GIVEN)
        assert code == 200 and r["proof"] and r["text"].startswith("Notice of illegal content")
        assert call(url, f"/web/copies/{n}/sent", ADMIN, "POST", {"to": "their form"})[0] == 200
        assert call(url, f"/web/copies/{n}/closed", ADMIN, "POST", {"result": "refused"})[0] == 200
        assert call(url, f"/web/copies/{n}/notice", ADMIN, "POST", GIVEN | {"statements": False})[0] == 400
        assert call(url, f"/web/copies/{n}/other", ADMIN, "POST", {})[0] == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_site_checks_the_proof_on_its_own_computer(site, tmp_path, capsys):
    site.cosign()
    n = site.leak(DOC[2000:6000])
    got = takedown.notice(site.c, n, GIVEN, 1)
    (tmp_path / "proof.json").write_text(got["proof"])
    (tmp_path / "page.html").write_text(site.web.pages[PLACE][1])
    (tmp_path / "trust.json").write_text(json.dumps(site.c.trust()))
    base = ["verify", "--notice", str(tmp_path / "proof.json"), "--page", str(tmp_path / "page.html"), "--trust", str(tmp_path / "trust.json"), "--k", "1"]
    assert main([*base, "--uploaded", "2099-01-01"]) == 0
    out = capsys.readouterr().out
    assert out.count("PASSED") == 5 and "does not show who owns the text" in out
    assert main([*base, "--uploaded", "2001-01-01T10:00"]) == 1
    (tmp_path / "proof.json").write_text("{")
    assert main(base) == 2
