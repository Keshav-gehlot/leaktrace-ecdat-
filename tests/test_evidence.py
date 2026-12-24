"""Evidence renewal on the server: ECDAT's inventory, the administrator's dates, receipts re-anchored in time."""
import json
import threading
from datetime import datetime, timezone

import pytest

from leaktrace import evidence
from leaktrace.central import Central, make_server
from leaktrace.inventory import UnmappedAlgorithm
from leaktrace.pqcore import SLHDSASigner
from leaktrace.renewal import RenewalError

from test_central import ADMIN, DIST, LOGK, POLICY, call, dbpath  # noqa: F401 (dbpath is a fixture)
from test_leakwatch import synthetic_doc

RENEWER = SLHDSASigner(seeds=(b"r" * 32, b"s" * 32, b"t" * 32))
NAMES = [c["name"] for c in evidence.own_inventory()["components"]]
LATE = {n: "2060-01-01" for n in NAMES}
SOON = LATE | {"ML-DSA-87": "2030-01-01"}      # the signature under every receipt ends first


def day(text):
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())


@pytest.fixture
def site(dbpath):  # noqa: F811
    now = [day("2027-01-09")]
    c = Central(dbpath, clock=lambda: now[0], distributor=DIST, log_signer=LOGK, master_key=b"m" * 32, renewer=RENEWER)
    c.set_policy(POLICY)
    c.register_document("DOC-A", "Q4", synthetic_doc(1), ["finance"])
    a = c.create_account("Alice", "finance")
    return c, now, a, [c.record_release("DOC-A", a, f"s{i}") for i in range(3)]


def test_receipts_renewed_in_time_outlive_their_signature_and_others_do_not(site):
    c, now, a, rs = site
    assert evidence.status(c)["configured"] is False and evidence.check_receipt(c, rs[0]) is None
    assert evidence.configure(c, SOON)["trusted_until"] == {"2030-01-01": 3}
    assert evidence.renew(c, 365) == {"renewed": 0, "lapsed": [], "untouched": 3}         # not due: left alone
    now[0] = day("2029-06-01")
    assert evidence.renew(c, 365) == {"renewed": 3, "lapsed": [], "untouched": 0}
    assert evidence.renew(c, 365)["renewed"] == 0                                         # once is enough
    late = c.record_release("DOC-A", a, "after")                                          # nobody renews this one
    now[0] = day("2031-01-01")
    s = evidence.status(c)
    assert s["renewed"] == 3 and s["lapsed"] == [late.log_index] and s["trusted_until"] == {"2060-01-01": 3}
    assert evidence.check_receipt(c, rs[0])[0] and not evidence.check_receipt(c, late)[0]
    assert evidence.renew(c, 365)["lapsed"] == [late.log_index]                           # too late cannot be repaired
    assert c.verify_log() and [x["ok"] for x in c.verify_receipt(rs[0], 1)][-1] is True


def test_the_renewal_is_in_the_log_and_survives_a_restart(site, dbpath):  # noqa: F811
    c, now, _, rs = site
    evidence.configure(c, SOON)
    now[0] = day("2029-06-01")
    evidence.renew(c, 365)
    [(text,)] = c.db.q("SELECT detail FROM events WHERE kind='evidence.renewed'")
    assert json.loads(text)["entries"] == [r.log_index for r in rs]
    again = Central(dbpath, clock=lambda: day("2035-01-01"), distributor=DIST, log_signer=LOGK, master_key=b"m" * 32, renewer=RENEWER)
    assert again.verify_log() and evidence.check_receipt(again, rs[1]) == (True, "ok")
    other = Central(dbpath, clock=lambda: day("2035-01-01"), distributor=DIST, log_signer=LOGK,
                    master_key=b"m" * 32, renewer=SLHDSASigner(seeds=(b"x" * 32, b"y" * 32, b"z" * 32)))
    assert evidence.check_receipt(other, rs[1]) == (False, "link 1: renewal key not trusted")


def test_a_stored_renewal_that_was_changed_is_refused(site):
    c, now, _, rs = site
    evidence.configure(c, SOON)
    now[0] = day("2029-06-01")
    evidence.renew(c, 365)
    i = rs[0].log_index
    good = json.loads(c.db.q("SELECT link FROM renewals WHERE idx=?", (i,))[0][0])
    assert evidence.link_json(evidence.link_from(good)) == good
    for change in ({"created": good["created"] - 1}, {"extra_deps": [["ML-DSA-87", "sign"]]}, {"signature": "00" * 29792},
                   {"index": 1}, {"kind": "rehash"}):
        c.db.q("UPDATE renewals SET link=? WHERE idx=?", (json.dumps(good | change), i))
        assert evidence.check_receipt(c, rs[0])[0] is False, change


def test_dates_must_be_complete_known_and_real(site):
    c, _, _, _ = site
    size = c.log.size
    for dates, error, why in [({k: v for k, v in LATE.items() if k != "SHAKE-256"}, RenewalError, "no deadline"),   # inside ML-DSA
                              ({}, RenewalError, "no deadline"),
                              (LATE | {"ML-DSA-87": "soon"}, RenewalError, "not a date"),
                              (LATE | {"ROT13": "2060-01-01"}, UnmappedAlgorithm, "ROT13")]:
        with pytest.raises(error, match=why):
            evidence.configure(c, dates)
    cbom = evidence.own_inventory()
    less = cbom | {"components": [x for x in cbom["components"] if x["name"] != "ML-DSA-87"], "dependencies": []}
    with pytest.raises(UnmappedAlgorithm, match="(?i)ml-dsa-87"):       # an inventory that overlooks our own signature
        evidence.configure(c, {k: v for k, v in LATE.items() if k != "ML-DSA-87"}, less)
    for broken in ({"components": "x"}, {"nothing": 1}, {"components": [{"type": "cryptographic-asset"}]}):
        with pytest.raises(ValueError):
            evidence.configure(c, LATE, broken)
    assert evidence.configured(c) is None and c.log.size == size
    with pytest.raises(RenewalError, match="dates first"):
        evidence.renew(c, 1)


def test_nist_dates_fill_empty_rows_only_when_asked_and_only_where_there_are_any(site):
    c, _, _, _ = site
    cbom = evidence.own_inventory()
    old = {"type": "cryptographic-asset", "bom-ref": "x/ecdsa", "name": "ECDSA"}
    cbom = cbom | {"components": cbom["components"] + [old]}
    rows = {r["name"]: r for r in evidence.configure(c, {"SHA-384": "2050-01-01"}, cbom, nist=True, otherwise="2060-01-01")["algorithms"]}
    assert (rows["ECDSA"]["date"], rows["SHA-384"]["date"], rows["ML-DSA-87"]["date"]) == ("2036-01-01", "2050-01-01", "2060-01-01")
    assert rows["ECDSA"]["nist"] == "deprecated after 2030, disallowed after 2035" and rows["ML-DSA-87"]["nist"] == "no end date"
    with pytest.raises(RenewalError, match="no deadline"):          # NIST has none for what LeakTrace uses: nothing is guessed
        evidence.configure(c, {}, cbom, nist=True)


def test_a_date_on_a_primitive_inside_the_signature_reaches_the_receipts(site):
    c, _, _, _ = site
    assert evidence.configure(c, LATE | {"SHAKE-256": "2032-01-01"})["trusted_until"] == {"2032-01-01": 3}


def test_when_the_log_hash_ends_the_content_is_hashed_again_under_another(site):
    c, now, _, rs = site
    evidence.configure(c, {k: v for k, v in LATE.items() if k != "SHA3-384"} | {"SHA-384": "2030-01-01"})
    now[0] = day("2029-06-01")
    with pytest.raises(RenewalError, match="SHA3-384"):
        evidence.renew(c, 365)
    evidence.configure(c, LATE | {"SHA-384": "2030-01-01", "SHA3-384": "2060-01-01"})
    assert evidence.renew(c, 365)["renewed"] == 3
    link = json.loads(c.db.q("SELECT link FROM renewals WHERE idx=?", (rs[0].log_index,))[0][0])
    assert (link["kind"], link["hash_alg"]) == ("rehash", "SHA3-384")
    now[0] = day("2031-01-01")
    assert evidence.check_receipt(c, rs[0]) == (True, "ok")


def test_erasing_a_person_takes_their_renewals_along(site):
    c, now, a, _ = site
    evidence.configure(c, SOON)
    now[0] = day("2029-06-01")
    evidence.renew(c, 365)
    c.erase_account(a, now=True)
    assert c.db.q("SELECT * FROM renewals") == [] and evidence.status(c)["receipts"] == 0 and c.verify_log()


def test_over_http_only_the_administrator_plans_and_renews(site):
    c, now, a, rs = site
    srv = make_server(c, ADMIN)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        c.answer_notice(a, None, c.notice(a)["version"], "agreed")
        tok = c.issue_user_token(a)
        for m, path, body in (("GET", "/evidence", None), ("POST", "/evidence/policy", {"dates": LATE}), ("POST", "/evidence/renew", {"margin_days": 1})):
            assert call(url, path, tok, m, body)[0] in (401, 403, 404)
            assert call(url, path, "", m, body)[0] == 401
        assert call(url, "/evidence", ADMIN)[1]["algorithms"][0].keys() == {"name", "date", "built_on", "nist"}
        for bad in ({}, {"dates": "x"}, {"dates": {"ML-DSA-87": 5}}, {"dates": LATE, "cbom": {"components": 1}}):
            assert call(url, "/evidence/policy", ADMIN, "POST", bad)[0] == 400
        assert call(url, "/evidence/policy", ADMIN, "POST", {"dates": SOON})[1]["configured"] is True
        now[0] = day("2029-06-01")
        assert call(url, "/evidence/renew", ADMIN, "POST", {"margin_days": -1})[0] == 400
        assert call(url, "/evidence/renew", ADMIN, "POST", {"margin_days": 365})[1]["renewed"] == 3
        from leaktrace.central import receipt_json
        last = call(url, "/verify", "", "POST", {"receipt": receipt_json(rs[0])})[1]["checks"][-1]
        assert last == {"check": "its algorithms are still trusted, or it was renewed in time", "ok": True}
    finally:
        srv.shutdown()
        srv.server_close()
