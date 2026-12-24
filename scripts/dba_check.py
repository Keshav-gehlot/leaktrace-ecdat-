"""What does LeakTrace notice when somebody with the database's password changes it behind the server's back?

    python scripts/dba_check.py "postgresql://user@/postgres"

Makes two databases of its own (leaktrace_dba, leaktrace_dba_copy), fills one with a small organisation, makes each change on a
fresh copy, and asks the server's own log check and a witness that had seen the log before. Drops both at the end.
The table in docs/architecture/2_SYSTEM_ARCHITECTURE.md comes from this script. It ends with an error when a line says "nobody"."""
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace import keyrequests, sharing  # noqa: E402
from leaktrace.central import Central, _token_hash, enrol_message  # noqa: E402
from leaktrace.pqcore import MLDSASigner, Recipient  # noqa: E402
from leaktrace.witness import Witness, WitnessError, sign_tree_head  # noqa: E402

DIST, LOG, WITNESS, MASTER = MLDSASigner(), MLDSASigner(), MLDSASigner(), b"m" * 32
POLICY = {"organisation": "Example Ltd", "contact": "privacy@example.org", "regions": ["eu", "in"], "keep_days": 400, "evidence_days": 1000}
RELEASE = "(SELECT min(idx) FROM events WHERE kind='document.released')"
CHANGES = {
    "A record's text": "UPDATE events SET detail='{\"x\":1}' WHERE idx=1",
    "A record's time": "UPDATE events SET at=at-86400 WHERE idx=1",
    "A release moved to another person": f"UPDATE events SET account_id=2 WHERE idx={RELEASE}",
    "A release moved to another document": f"UPDATE events SET doc_id='B' WHERE idx={RELEASE}",
    "A release and the entry that names its person": f"UPDATE events SET account_id=2 WHERE idx IN ({RELEASE}, {RELEASE}+1)",
    "A finding about a person made up and added": "INSERT INTO events(idx, at, kind, account_id, doc_id, detail, entry, salt) "
                                                  "SELECT max(idx)+1, 5, 'finding.device', 2, 'A', '{\"sha384\":\"0\"}', decode('00', 'hex'), decode('00', 'hex') FROM events",
    "The newest records removed": "DELETE FROM events WHERE idx>(SELECT max(idx)-2 FROM events)",
    "The newest records and every signed head over them removed": "DELETE FROM cosignatures; DELETE FROM heads; DELETE FROM events WHERE idx>(SELECT max(idx)-2 FROM events)",
    "A person's role": "UPDATE accounts SET role='board' WHERE id=2",
    "A person's name": "UPDATE accounts SET name='Somebody else' WHERE id=2",
    "Who may open a document": "INSERT INTO shares(doc_id, kind, who) VALUES ('A', 'role', 'board')",
    "The same, in the table that older versions used": "INSERT INTO document_roles VALUES ('A', 'board')",
    "A share that was taken back put in again, with its old mark": "INSERT INTO shares SELECT * FROM was",
    "A share removed": "DELETE FROM shares WHERE doc_id='B'",
    "A person put into a group": "INSERT INTO group_members(group_id, account_id) VALUES (1, 2)",
    "A document's title": "UPDATE documents SET title='Something else' WHERE doc_id='A'",
    "A document's fingerprints": "UPDATE documents SET prints='[]' WHERE doc_id='A'",
    "A made-up sign-in key for a person": f"INSERT INTO user_tokens(account_id, token_hash, issued_at) VALUES (1, '{_token_hash('made up')}', 0)",
    "A person's password": "UPDATE mailboxes SET password='00$00' WHERE account_id=2",
    "A person's own signing key": "UPDATE recipient_keys SET public_key=decode('00', 'hex')",
    "A witness of one's own": "INSERT INTO witnesses(key_id, alg, public_key, label) VALUES (repeat('0', 96), 'ML-DSA-87', '00', 'mine')",
    "A consent that was never given": "INSERT INTO notice_answers(who, version, answer, at) SELECT 'account:2', version, 'agreed', at FROM notice_answers",
    "The rule that documents leave by key request only": "DELETE FROM settings WHERE name='key_requests_only'",
}


def main() -> int:
    admin, name = sys.argv[1], "leaktrace_dba"

    def url(db: str) -> str:
        return urlsplit(admin)._replace(path="/" + db).geturl()

    def server(db: str) -> Central:
        return Central(url(db), distributor=DIST, log_signer=LOG, master_key=MASTER)
    with psycopg.connect(admin, autocommit=True) as root:
        for db in (name, name + "_copy"):
            root.execute(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
        root.execute(f"CREATE DATABASE {name}")
        c = server(name)
        for person in ("Person 1", "Person 2"):
            c.create_account(person, "finance")
        for doc in "AB":
            c.register_document(doc, f"Report {doc}", " ".join(f"{doc}word{i}" for i in range(400)), ["finance"])
        c.fetch_file(1, "A", "session 1")
        c.fetch_file(1, "B", "session 2")
        c.set_policy(POLICY)
        c.answer_notice(1, None, c.notice(1)["version"], "agreed")
        sharing.make_group(c, "Board")
        s, box = MLDSASigner(), Recipient()
        c.enrol_keys(1, s.alg, s.public_key(), box.alg, box.public_key(), s.sign(enrol_message(s.alg, s.public_key(), box.alg, box.public_key())))
        keyrequests.set_only_way(c, True, 0)
        sharing.share(c, "A", "role", "sales")
        c.db.q("CREATE TABLE was AS SELECT * FROM shares WHERE who='sales'")
        sharing.unshare(c, "A", "role", "sales")
        c.record_release("A", 1, "session 3")    # the newest two entries: they change no table, so no digest of a table misses them
        head = c.head()
        # somebody who knows how the server hashes a record can change both; only what others signed before shows it
        at, kind, a, d, doc, salt, state = c.db.q("SELECT at, kind, account_id, device_id, doc_id, salt, state FROM events WHERE idx=1")[0]
        entry = c._entry(bytes(salt), kind, at, a, d, doc, {"x": 1}, state).hex()
        both = {"A record's text and its hash together": f"UPDATE events SET detail='{json.dumps({'x': 1})}', entry=decode('{entry}', 'hex') WHERE idx=1"}
        c.db.conn.close()
        missed = 0
        print("| Changed in the database | The server's own check | A witness that saw the log before | Noticed by |\n|---|---|---|---|")
        for what, sql in (both | CHANGES).items():
            root.execute(f"CREATE DATABASE {name}_copy TEMPLATE {name}")
            with psycopg.connect(url(name + "_copy"), autocommit=True) as db:
                if [db.execute(one).rowcount for one in sql.split("; ")][-1] < 1:
                    sys.exit(f"changed nothing: {what}")
            w = Witness(WITNESS, LOG.public_key())
            w.cosign(head)
            c = server(name + "_copy")
            own = c.verify_log() and not c.records.check()
            try:
                w.cosign(sign_tree_head(c.log, LOG, 200))
                seen = True
            except WitnessError:
                seen = False
            c.db.conn.close()
            missed += own and seen
            by = " and ".join(n for n, ok in (("server", own), ("witness", seen)) if not ok) or "**nobody**"
            print(f"| {what} | {'passes' if own else 'fails'} | {'signs again' if seen else 'refuses'} | {by} |")
            root.execute(f"DROP DATABASE {name}_copy WITH (FORCE)")
        root.execute(f"DROP DATABASE {name} WITH (FORCE)")
    return int(bool(missed))


if __name__ == "__main__":
    sys.exit(main())
