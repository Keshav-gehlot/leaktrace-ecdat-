"""One-command end-to-end check of LeakTrace on this machine (Windows, Linux or macOS).

Starts the central server on a free local port with a throw-away database,
then walks the whole flow over HTTP: people and roles, a document, role-based
download, refused access, witness cosigning and the gate inputs, the device
agent finding a copy in a sync folder, the test-only leaker check, and the SOC
side. Prints one line per step and exits non-zero on the first failure.

    python -m leaktrace.smoke        (or: leaktrace smoke, python scripts/smoke.py)
"""

from __future__ import annotations

import base64
import json
import random
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

from . import viewer
from .agent import Agent, _http, on_battery
from .central import Central, cosign_remote, make_server
from .gate import KeyReleaseGate
from .leakwatch import Index
from .pqcore import MLDSASigner
from .receipts import key_id
from .witness import Witness

ADMIN = "smoke-test-admin-token-0123456789"


def doc_text(seed: int) -> str:
    r = random.Random(seed)
    return " ".join("".join(r.choice(["ka", "ri", "to", "men", "sa", "lo", "ver"]) for _ in range(3)) for _ in range(400))


def agree(url, token):
    call(url, "/notice/answer", token, "POST", {"version": call(url, "/notice", token)[1]["version"], "answer": "agreed"})


def call(url, path, token="", method="GET", body=None):
    req = urllib.request.Request(url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def step(name: str, ok: bool) -> None:
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        sys.exit(1)


def main(argv: list[str] | None = None) -> None:
    print(f"Python {sys.version.split()[0]} on {sys.platform}; power: "
          f"{ {True: 'battery', False: 'mains', None: 'unknown'}[on_battery()] }")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        dist, logk, w1 = (MLDSASigner(seed=bytes([i]) * 32) for i in (1, 2, 3))
        central = Central(tmp / "smoke.db", distributor=dist, log_signer=logk,
                          testmark_key=b"smoke-test-only", master_key=bytes(32))
        central.set_policy({"organisation": "Example Org", "contact": "privacy@example.org"})
        srv = make_server(central, ADMIN)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"

        def admin(m, p, b=None):
            return _http(url, ADMIN, m, p, b)
        try:
            alice = admin("POST", "/accounts", {"name": "Alice", "role": "finance"})["account_id"]
            bob = admin("POST", "/accounts", {"name": "Bob", "role": "sales"})["account_id"]
            sam = admin("POST", "/accounts", {"name": "Sam", "role": "soc"})["account_id"]
            admin("POST", "/documents", {"doc_id": "DOC-A", "title": "Q4 budget", "text": doc_text(1), "roles": ["finance"]})
            step("server up, accounts and document registered", True)

            ta = admin("POST", f"/accounts/{alice}/token", {})["token"]
            tb = admin("POST", f"/accounts/{bob}/token", {})["token"]
            ts = admin("POST", f"/accounts/{sam}/token", {})["token"]
            step("nobody gets a file before agreeing to the privacy notice", call(url, "/files/DOC-A", ta)[0] == 403)
            for t in (ta, tb, ts):
                agree(url, t)
            code, got = call(url, "/files/DOC-A", ta)
            alice_copy = base64.b64decode(got["content_b64"]).decode("utf-8") if code == 200 else ""
            step("finance user downloads the finance file (signed receipt)", code == 200 and "receipt" in got)
            step("sales user is refused", call(url, "/files/DOC-A", tb)[0] == 403)

            admin("POST", "/documents/DOC-A/access", {"kind": "person", "who": bob, "look_only": True})
            code, page = call(url, "/files/DOC-A/view?page=1", tb)
            if viewer.ready():
                step("sales user may now look at a page, but not save the file", code == 200 and page["png_b64"].startswith("iVBOR")
                     and call(url, "/files/DOC-A", tb)[0] == 403)
            else:
                print("SKIP looking at pages: pypdfium2 and Pillow are not installed", flush=True)

            admin("POST", "/witnesses", {"alg": w1.alg, "public_key": w1.public_key().hex(), "label": "w1"})
            witness = Witness(w1, bytes.fromhex(admin("GET", "/log/key")["public_key"]))
            step("witness cosigns the central log", cosign_remote(url, witness, admin) == {"accepted": True})
            req = central.release_request(got["receipt"]["log_index"], 1)
            gate = KeyReleaseGate(dist.public_key(), logk.public_key(), {key_id(w1.alg, w1.public_key()): (w1.alg, w1.public_key())},
                                  1, {b"DOC-A": b"k" * 32})
            step("key-release gate accepts Alice's receipt", gate.release(req) == b"k" * 32)

            did = admin("POST", "/devices", {"account_id": alice, "label": "alice-laptop"})
            agree(url, did["token"])
            sync = tmp / "OneDrive"
            sync.mkdir()
            (sync / "notes.txt").write_text(alice_copy, encoding="utf-8")
            agent = Agent(Index.load(_http(url, did["token"], "GET", "/prints")), tmp / "queue.jsonl", [sync],
                          run_on_battery=True, sleep=lambda s: None,
                          upload=lambda rec: "log_index" in _http(url, did["token"], "POST", "/findings", rec))
            step("device agent finds the copy in OneDrive and syncs it", agent.scan_once()["findings"] == 1)

            excerpt = " ".join(alice_copy.split(" ")[50:150])
            code, idn = call(url, "/soc/identify", ts, "POST", {"doc_id": "DOC-A", "text": excerpt})
            step("SOC test-only check names Alice from an excerpt", code == 200 and idn["accounts"] == [alice])
            kinds = [a["kind"] for a in call(url, "/soc/alerts", ts)[1]]
            step("SOC alert feed shows refusal, device finding, identification",
                 list(dict.fromkeys(kinds)) == ["access.denied", "finding.device", "finding.identified"])
            step("SOC cannot administer", call(url, "/accounts", ts, "POST", {"name": "Eve"})[0] == 401)
            step("log integrity check passes", call(url, "/soc/integrity", ts)[1]["log_ok"] is True)
        finally:
            srv.shutdown()
            srv.server_close()
            central.db.conn.close()
    print("ALL PASS")


if __name__ == "__main__":
    main()
