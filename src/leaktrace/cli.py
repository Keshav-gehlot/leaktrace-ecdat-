"""`leaktrace`: one command for the whole flow, on top of the central server.

    leaktrace start   [--home DIR] [--no-browser]      local server + web console, keys and database in one folder
    leaktrace demo | smoke | agent | ecdat ...         the other entry points (python -m leaktrace.demo and so on)
    leaktrace serve   --db leaktrace.db --k 1          run the central server (same flags as python -m leaktrace.central)
    leaktrace trust   --server URL --out trust.json    pin the public keys once (distributor, log, witnesses)
    leaktrace release --server URL --doc D --account N [--session S] [--out receipt.json]
    leaktrace cosign  --server URL --keys DIR --name w1 [--register]
    leaktrace protect-keys --keys DIR                   encrypt the key files under a passphrase
    leaktrace records [--accept]                        on the server: was its database changed by somebody else?
    leaktrace request --server URL --index N --out request.json
    leaktrace verify  --trust trust.json --request request.json --k K
    leaktrace package --server URL --finding N --out F  one file with the evidence behind a finding, or --doc D for a document
    leaktrace pins    --trust trust.json --out pins.json    read the outside stores directly (their settings: docs/SERVICES.md)
    leaktrace verify  --trust trust.json --package F --pins pins.json --k K    check it without the server
    leaktrace notice  --server URL [--answer agreed]    a person reads and answers the privacy notice
    leaktrace keys    --server URL --keys DIR           a person makes and enrols their own keys
                      [--backup FILE | --restore FILE | --accept KEY | --settle]    take them to another device; settle a changed key
    leaktrace open    --server URL --doc D --out FILE [--keys DIR]   a person opens a file their role allows;
                                                        with --keys their own signature goes into the receipt
    leaktrace scan    --server URL --urls urls.txt      LeakWatch public scan

Tokens come from the environment, never from flags (flags end up in shell history):
LEAKTRACE_ADMIN_TOKEN for release, request, cosign --register and scan; LEAKTRACE_TOKEN (a
person's own sign-in token) for notice, keys and open. `verify` needs no server and no token: it checks a release with
the keys pinned by `trust`, so a server that later swaps its keys cannot pass it.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
from pathlib import Path

from . import fetch, watch
from .agent import _http
from .central import _seed, cosig_from, cosign_remote, receipt_from, sth_from
from .gate import GateRefused, KeyReleaseGate, ReleaseRequest
from .witness import WitnessError


def _write(path: str, obj) -> None:
    Path(path).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _token(name: str) -> str:
    t = os.environ.get(name, "")
    if not t:
        raise SystemExit(f"set {name} in the environment")
    return t


def verify(trust: dict, request: dict, k: int) -> str | None:
    """None if the release evidence checks out against the pinned keys, else the reason."""
    if k < 1:
        return "k must be at least 1"
    if not trust.get("distributor") or not trust.get("log"):
        return "trust file has no distributor or log key"
    witnesses = {bytes.fromhex(w["key_id"]): (w["alg"], bytes.fromhex(w["public_key"])) for w in trust["witnesses"]}
    try:
        req = ReleaseRequest(receipt_from(request["receipt"]), sth_from(request["sth"]),
                             [cosig_from(c) for c in request["cosignatures"]],
                             [bytes.fromhex(p) for p in request["inclusion_proof"]])
    except (KeyError, TypeError, ValueError) as e:
        return f"malformed request file: {e}"
    # ponytail: the gate's own checks, with the document marked known; the key itself stays with the gate
    gate = KeyReleaseGate(bytes.fromhex(trust["distributor"]["public_key"]), bytes.fromhex(trust["log"]["public_key"]),
                          witnesses, k, {req.receipt.document_id: b""})
    try:
        gate.check(req)
    except GateRefused as e:
        return str(e)
    return None


SERVICES = """# Optional services for this LeakTrace server. Take the # away from a line and fill it in, then start again.
# These values work like passwords: do not share this file. docs/SERVICES.md explains each one.

# Database at Neon or any other PostgreSQL, instead of the file next to this one:
#LEAKTRACE_DB=postgresql://USER:PASSWORD@HOST/neondb?sslmode=require

# Alert mails through Resend:
#LEAKTRACE_RESEND_KEY=
#LEAKTRACE_ALERT_MAIL_TO=
#LEAKTRACE_ALERT_MAIL_FROM=

# Alerts to a chat webhook:
#LEAKTRACE_ALERT_URL=

# Proof outside this server of what the log looked like, at Cloudflare D1 (ACCOUNT_ID/DATABASE_ID) and MongoDB:
#LEAKTRACE_CLOUDFLARE_D1=
#LEAKTRACE_CLOUDFLARE_TOKEN=
#LEAKTRACE_MONGODB=

# Web search for the public web watch, through Firecrawl (it sees the words you search for):
#LEAKTRACE_FIRECRAWL_KEY=

# Live work accounts that people connect themselves (first switch it on in the privacy notice).
# Gmail and Google Drive, with an OAuth client of your organisation:
#LEAKTRACE_GOOGLE_CLIENT_ID=
#LEAKTRACE_GOOGLE_CLIENT_SECRET=
# Another mail server, read over IMAP with TLS:
#LEAKTRACE_IMAP_HOST=
# The console's address, if people open it at another one than http://127.0.0.1:8750:
#LEAKTRACE_CONSOLE_URL=

# Let people without an account hand in a copy they saw: the https address at which your proxy or tunnel shows that page.
# It must lead to port 8752 of this computer, or to the port in the second line:
#LEAKTRACE_HAND_IN_URL=
#LEAKTRACE_HAND_IN_PORT=

# One encrypted backup a day of the database file and the server's keys, tried after it is written; the newest 7 are kept.
# Choose a folder on another disk. Without the passphrase (12 characters or more) nobody can open them: keep it somewhere else, too.
# Then switch backups on in the privacy notice:
#LEAKTRACE_BACKUP_FOLDER=
#LEAKTRACE_BACKUP_PASSPHRASE=

# How many requests a minute one person or device may send; 0 switches the limit off:
#LEAKTRACE_REQUESTS_PER_MINUTE=600

# Installed programs, here and on everybody's devices, fetch new versions by themselves. To switch that off:
#LEAKTRACE_UPDATES=off
"""


def services(file: Path) -> list[str]:
    """Read NAME=VALUE lines into the environment; what is set there already wins. Makes the file if it is missing.
    Returns the names it set."""
    if not file.exists():
        fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(SERVICES)
        return []
    new = []
    known = {line[1:].split("=")[0] for line in SERVICES.splitlines() if line.startswith("#LEAKTRACE_")}
    for n, line in enumerate(file.read_text(encoding="utf-8-sig").splitlines(), 1):
        name, eq, value = line.partition("=")
        if line.strip() and not line.lstrip().startswith("#"):
            if not eq or name.strip() not in known:
                raise ValueError(f"line {n} is not one of the settings in this file")     # never the line itself: it may hold a password
            if value.strip() and name.strip() not in os.environ:
                os.environ[name.strip()] = value.strip().strip("\"'")
                new.append(name.strip())
    return new


def _console(url: str, token: str) -> str:
    """The console's address, with a link that signs the administrator in. Not on Linux: there everybody on the computer can
    read the command line a browser is started with."""
    from .central import sign_in_code
    return url + ("#once=" + sign_in_code(token) if sys.platform in ("win32", "darwin") else "")


def _runs(url: str) -> bool:
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return b"LeakTrace" in r.read(4096)
    except (OSError, http.client.HTTPException):        # nothing there, or something that is no web server
        return False


def start(argv: list[str]) -> int:
    """One-step use: makes the admin token once, serves the console on 127.0.0.1 only and opens it,
    and lets enrolled laptops and phones connect over the local network."""
    import threading
    import webbrowser

    from . import network, ops, update
    from .central import CentralError, DatabaseGone, central_from_folder, db_name, keep_to_times, make_server
    ap = argparse.ArgumentParser(prog="leaktrace start", description=start.__doc__)
    ap.add_argument("--home", type=Path, default=_home(), help="folder for keys and database (default: %(default)s)")
    ap.add_argument("--port", type=int, default=8750)
    ap.add_argument("--k", type=int, default=1, help="witness cosignatures the gate needs")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--device-port", type=int, default=8751, help="port for enrolled devices")
    ap.add_argument("--no-devices", action="store_true", help="do not listen on the network")
    ap.add_argument("--address", action="append", default=[], help="another address devices can use for this computer")
    again = os.environ.pop("LEAKTRACE_RESUME", "")      # set by update.serve: the options of the version before
    if again:
        was = json.loads(again)
        os.chdir(was["folder"])
        argv = was["options"] + ["--no-browser"] * ("--no-browser" not in was["options"])
    a = ap.parse_args(argv)
    a.home.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        from_file = services(a.home / "services.txt")
    except ValueError as e:
        print(f"{a.home / 'services.txt'}: {e}", file=sys.stderr)
        return 1
    db = os.environ.get("LEAKTRACE_DB") or str(a.home / "leaktrace.db")
    keys = a.home / "leaktrace-keys"
    token = _seed(keys, "admin").hex()
    if a.port and not again and _runs(url := f"http://127.0.0.1:{a.port}/"):        # Windows would let two servers share the port
        print(f"LeakTrace Server is running already: {url}", file=sys.stderr if a.no_browser else sys.stdout)
        return 1 if a.no_browser else int(not webbrowser.open(_console(url, token)))
    try:
        central = central_from_folder(db, keys)
    except CentralError as e:
        print(f"Cannot open {db_name(db)}: {e}.\nMove that file away, then start again.", file=sys.stderr)
        return 1
    except (DatabaseGone, ValueError) as e:
        print(f"Cannot start: {e}. Check {a.home / 'services.txt'}.", file=sys.stderr)
        return 1
    update.record(central, update.installed())

    def listen(port: int, where: str = "127.0.0.1", admin: str | None = None, **how):
        try:
            return make_server(central, admin, where, port, a.k, **how)
        except (OSError, OverflowError) as e:
            raise SystemExit(f"Cannot start: port {port} cannot be used ({e}). Another program may have it: end that one, or choose another port "
                             "(--port, --device-port, LEAKTRACE_HAND_IN_PORT).") from None
    srv = listen(a.port, admin=token)
    listeners = [srv]
    where = "off (--no-devices)" if a.no_devices else "off: this Python is older than 3.13; use the built program"
    if not a.no_devices and network.supported():
        central.link_secret = _seed(keys, "devices")
        devices = listen(a.device_port, "0.0.0.0")
        network.use_tls(devices, central.link_secret)
        port = devices.server_address[1]
        central.device_urls = [f"https://{x}:{port}" for x in [*a.address, *network.addresses()]]
        threading.Thread(target=devices.serve_forever, daemon=True).start()
        listeners.append(devices)
        where = ", ".join(central.device_urls)
    outside = ""
    if central.hand_in_url:
        page = listen(int(os.environ.get("LEAKTRACE_HAND_IN_PORT") or 8752), public=True)
        threading.Thread(target=page.serve_forever, daemon=True).start()
        listeners.append(page)
        outside = f"Page for people without an account: {central.hand_in_url}, which must lead to http://127.0.0.1:{page.server_address[1]}\n"
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    central.console_url = central.console_url or url.rstrip("/")
    keep_to_times(central)
    ops.keep(central, db, keys)
    print(f"LeakTrace console: {url}\nAdmin token (keep it private): {token}\n"
          f"Devices connect to: {where}\n{outside}"
          f"Database: {db_name(db)}\nKeys and settings: {a.home}\nLeave this window open. Press Ctrl+C to stop."
          + ("" if a.no_browser or sys.platform not in ("win32", "darwin") else "\nThe console opens signed in. To open it again later, start LeakTrace Server once more."), flush=True)
    if not a.no_browser:
        webbrowser.open(_console(url, token))
    update.serve(listeners, central.updates, argv, from_file)
    return 0


OTHERS = {"read": "leaktrace.extract", "demo": "leaktrace.demo", "smoke": "leaktrace.smoke", "agent": "leaktrace.agent", "ecdat": "ecdat.__main__",
          "apply-update": "leaktrace.update"}      # the last one is run by the system's service, as root


def _home() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "share") / "LeakTrace"


def _records(a) -> int:
    from .central import central_from_folder
    from .records import NAMES
    keys = Path(a.keys) if a.keys else a.home / "leaktrace-keys"
    if not a.db:
        services(a.home / "services.txt")
    db = a.db or os.environ.get("LEAKTRACE_DB") or str(a.home / "leaktrace.db")
    if not (keys / "master.seed").exists() and not (keys / "master.seed.enc").exists():
        raise SystemExit(f"there are no server keys in {keys}; run this on the server's computer")
    c = central_from_folder(db, keys)
    wrong = c.records.check()
    for w in wrong[:200]:
        print(f"{NAMES.get(w['table'], w['table'])}{' ' + w['row'] if w['row'] else ''}: {w['why']}")
    if len(wrong) > 200:
        print(f"and {len(wrong) - 200} more")
    if not wrong:
        print("Everything in the database is as this server wrote it.")
    elif a.accept:
        c.records.accept()
        left = len(c.records.check())
        print("Accepted, and written into the log." + (f" {left} log record(s) stay marked: a changed log record can never be made good." if left else ""))
    else:
        print("The server does not act on these rows. Find out who did this. If the tables are right as they are now: leaktrace records --accept")
    c.db.conn.close()
    return 0 if not wrong or a.accept else 1


def _backup(a) -> int:
    """leaktrace backup and restore. The passphrase is asked for, or taken from LEAKTRACE_BACKUP_PASSPHRASE."""
    import getpass

    from . import ops
    if a.cmd == "backup" and not a.check:
        services(a.home / "services.txt")
    phrase = os.environ.get("LEAKTRACE_BACKUP_PASSPHRASE") or getpass.getpass("Passphrase of the backup: ")
    try:
        if a.cmd == "restore":
            ops.restore(a.file, a.to, phrase)
            print(f"Restored to {a.to}. Start it with: leaktrace start --home \"{a.to}\"\nBefore that read docs/OPERATIONS.md: witnesses refuse a log that got shorter, "
                  "and what was erased after the backup has to be erased again.")
            return 0
        got = ops.check(a.file, phrase) if a.check else ops.backup(os.environ.get("LEAKTRACE_DB") or str(a.home / "leaktrace.db"), a.home / "leaktrace-keys", a.file, phrase)
    except (ops.BackupError, OSError) as e:
        print(f"NOT DONE: {e}", file=sys.stderr)
        return 1
    print(f"{a.file}: the log in it was checked, {got['entries']:,} entries." if got["database"] else
          f"{a.file}: only the server's keys. The database is at PostgreSQL: use the backups of the service that runs it.")
    if got.get("left_out"):
        print(f"Not in it, because LeakTrace did not make them: {', '.join(got['left_out'])}", file=sys.stderr)
    if got.get("changed_outside"):
        print(f"{got['changed_outside']} row(s) were changed outside LeakTrace before this backup: leaktrace records", file=sys.stderr)
    return 0


def _own_keys(a) -> None:
    """leaktrace keys: make and enrol them, or bring them to another device and back."""
    import getpass
    folder = Path(a.keys)
    if a.settle:
        print(f"noted anew. What was noted before is kept in {watch.settle(folder)}")
    elif a.accept:
        waiting = folder / "new-key.json"
        key = json.loads(waiting.read_text(encoding="utf-8"))["key"] if waiting.exists() else ""
        fetch.accept_key(folder, key if len(a.accept) >= 16 and key.startswith(a.accept) else "")
        print("accepted. Now try again what you wanted to do.")
    elif a.backup:
        phrase = getpass.getpass("Passphrase for the backup, 12 characters or more: ")
        if phrase != getpass.getpass("The same again: "):
            raise fetch.Refusal("the two passphrases differ")
        kept = fetch.back_up(folder, phrase)
        with os.fdopen(os.open(a.backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump(kept, f)
        print(f"written: {a.backup}. Whoever has it and the passphrase can sign as you.")
    elif a.restore:
        try:
            kept = json.loads(a.restore.read_bytes())
        except ValueError:
            kept = {}
        kid, own = fetch.bring(_ask(a), folder, kept, getpass.getpass("Passphrase of the backup: "))
        print(f"your keys {kid[:16]} are in {folder} now." if own else f"added {kid[:16]}. You go on signing with the keys that were there.")
    else:
        print(f"enrolled. Your key ID, to compare with your administrator in person:\n{fetch.enrol(_ask(a), folder)}")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["start"]:
        return start(argv[1:])
    if argv and argv[0] in OTHERS:
        from importlib import import_module
        return import_module(OTHERS[argv[0]]).main(argv[1:]) or 0
    if argv[:1] == ["serve"]:
        from .central import main as serve
        serve(argv[1:])
        return 0
    ap = argparse.ArgumentParser(prog="leaktrace", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (("start", "local server and web console in one step"), ("demo", "Review 1 demo"),
                       ("smoke", "end-to-end check"), ("agent", "device agent"),
                       ("ecdat", "cryptographic inventory (CBOM)"), ("serve", "run the central server")):
        sub.add_parser(name, help=text)
    p = sub.add_parser("trust", help="pin the server's public keys")
    p.add_argument("--server", required=True)
    p.add_argument("--out", default="trust.json")
    p = sub.add_parser("add", help="protect a file (admin token); with --sealed it is encrypted here and the server cannot open it alone")
    p.add_argument("file", type=Path)
    p.add_argument("--server", required=True)
    p.add_argument("--doc", required=True, help="an ID for it")
    p.add_argument("--title", default="")
    p.add_argument("--role", nargs="*", default=[], help="roles that may open it")
    p.add_argument("--sealed", action="store_true")
    p.add_argument("--no-fingerprints", action="store_true", help="with --sealed: keep nothing on the server that a guess could be checked against; copies of the file are then not found either")
    p.add_argument("--trust", default="trust.json", help="with --sealed: the witness keys you compared once (leaktrace trust)")
    p = sub.add_parser("release", help="record a signed release to a person")
    p.add_argument("--server", required=True)
    p.add_argument("--doc", required=True)
    p.add_argument("--account", type=int, required=True)
    p.add_argument("--session", default="")
    p.add_argument("--out")
    p = sub.add_parser("cosign", help="act as a witness: check the log grew, cosign its head")
    p.add_argument("--server", required=True)
    p.add_argument("--keys", default="leaktrace-witness")
    p.add_argument("--name", default="w1")
    p.add_argument("--register", action="store_true", help="register this witness first (admin token)")
    p.add_argument("--every", type=int, default=0, metavar="SECONDS", help="keep running and sign whenever the log has grown")
    p.add_argument("--share", default="", metavar="PLACE", help="write a note with the newest signed state into this folder or file, for the other witnesses")
    p.add_argument("--compare", nargs="*", default=[], metavar="PLACE", help="read the other witnesses' notes: a folder, files or https addresses. Shows a server that gives "
                   "each witness another log")
    p = sub.add_parser("protect-keys", help="encrypt the key files in a folder (LEAKTRACE_KEY_PASSPHRASE)")
    p.add_argument("--keys", required=True)
    p = sub.add_parser("records", help="on the server's computer: list what was changed in the database outside LeakTrace")
    p.add_argument("--home", type=Path, default=_home(), help="folder of `leaktrace start` (default: %(default)s)")
    p.add_argument("--db", default="", help="only with `leaktrace serve`: its database")
    p.add_argument("--keys", default="", help="only with `leaktrace serve`: its key folder")
    p.add_argument("--accept", action="store_true", help="you looked at the list, and the tables are right as they are now; this goes into the log")
    p = sub.add_parser("backup", help="on the server's computer: write the database and the server's keys into one encrypted file, and try it")
    p.add_argument("file", type=Path)
    p.add_argument("--home", type=Path, default=_home(), help="folder of `leaktrace start` (default: %(default)s)")
    p.add_argument("--check", action="store_true", help="only try a backup that is there already")
    p = sub.add_parser("restore", help="unpack a backup into a new folder; then: leaktrace start --home FOLDER")
    p.add_argument("file", type=Path)
    p.add_argument("--to", type=Path, required=True)
    p = sub.add_parser("request", help="fetch the key-release gate inputs for one release")
    p.add_argument("--server", required=True)
    p.add_argument("--index", type=int, required=True)
    p.add_argument("--out", default="request.json")
    p = sub.add_parser("package", help="write the evidence behind a finding or a document into one file that anybody can check (administrator or security team)")
    p.add_argument("--server", required=True)
    p.add_argument("--finding", type=int, help="number of the finding (its log entry)")
    p.add_argument("--doc", default="", help="instead of a finding: all copies of this document")
    p.add_argument("--person", type=int, help="only the copies that went to this person")
    p.add_argument("--copy", action="store_true", help="put the found copy into it, if the server kept it")
    p.add_argument("--to", type=int, help="encrypt it to this person's own key")
    p.add_argument("--out", type=Path, help="default: the name the server gives it")
    p = sub.add_parser("pins", help="read the log's pins from the outside stores directly, not from the server")
    p.add_argument("--trust", default="trust.json")
    p.add_argument("--out", default="pins.json")
    p = sub.add_parser("verify", help="check a release or an evidence package offline against pinned keys")
    p.add_argument("--trust", default="trust.json")
    p.add_argument("--request", default="request.json")
    p.add_argument("--package", type=Path, help="an evidence package (.ltp)")
    p.add_argument("--pins", type=Path, help="with --package: what `leaktrace pins` wrote")
    p.add_argument("--dates", type=Path, help='with --package: your own end dates, such as {"ML-DSA-87": "2040-12-31"}, instead of the server\'s')
    p.add_argument("--keys", type=Path, help="with --package: your key folder, if the package was encrypted to you")
    p.add_argument("--notice", type=Path, help="the proof that came with a request to remove a page")
    p.add_argument("--page", type=Path, help="with --notice: the page or file as you have it")
    p.add_argument("--uploaded", help="with --notice: when it was uploaded, such as 2026-12-20 or 2026-12-20T14:30 (UTC)")
    p.add_argument("--json", action="store_true", help="with --package or --notice: the result as JSON")
    p.add_argument("--k", type=int, required=True, help="witness cosignatures required")
    p = sub.add_parser("keys", help="make your own signing and delivery keys on this computer and enrol them")
    p.add_argument("--server", required=True)
    p.add_argument("--keys", default="leaktrace-mykeys", help="folder for your private keys; keep it, share it with nobody")
    p.add_argument("--backup", type=Path, metavar="FILE", help="write your keys to a file under a passphrase, for another device or a browser")
    p.add_argument("--restore", type=Path, metavar="FILE", help="take your keys from such a file")
    p.add_argument("--settle", action="store_true", help="note the server anew, after your administrator explained in another way why its keys or its log changed")
    p.add_argument("--accept", metavar="KEY", help="accept the new key of a person or witness you asked about it (its whole ID, or the part you were shown)")
    p = sub.add_parser("open", help="open a file your role allows (signed, logged release)")
    p.add_argument("--server", required=True)
    p.add_argument("--doc", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--keys", help="sign for this release with your own keys (leaktrace keys); the copy comes encrypted to them")
    p = sub.add_parser("notice", help="read the privacy notice, answer it, or withdraw")
    p.add_argument("--server", required=True)
    p.add_argument("--answer", choices=["agreed", "declined", "withdrawn"])
    p = sub.add_parser("report", help="hand in copies seen elsewhere: files, saved mails, zip archives, or a folder of them "
                                      "such as a mail or Drive DLP export")
    p.add_argument("--server", required=True)
    p.add_argument("--source", required=True, help="where they were seen")
    p.add_argument("paths", nargs="+", type=Path)
    p = sub.add_parser("mail", help="LeakTrace's own mail: without options the inbox; needs LEAKTRACE_TOKEN")
    p.add_argument("--server", required=True)
    p.add_argument("--sent", action="store_true", help="list what you sent instead")
    p.add_argument("--people", action="store_true", help="the address book")
    p.add_argument("--to", nargs="+", metavar="ADDRESS", help="send a message")
    p.add_argument("--subject", default="")
    p.add_argument("--text", default="")
    p.add_argument("--file", nargs="+", type=Path, default=[], help="files to send along")
    p.add_argument("--seal", action="store_true", help="only the people addressed can read it; the server cannot, and does not compare it (needs --keys)")
    p.add_argument("--keys", help="folder with your keys, to seal and to open sealed messages")
    p.add_argument("--read", type=int, metavar="ID", help="show one message")
    p.add_argument("--save", type=Path, metavar="FOLDER", help="with --read: save its files there")
    p.add_argument("--delete", type=int, metavar="ID")
    p = sub.add_parser("scan", help="read public web pages once from this computer and report copies; the server does the same "
                                    "on a schedule for what is on its web list")
    p.add_argument("--server", required=True)
    p.add_argument("--urls", required=True, help="file with one https address per line")
    p.add_argument("--follow", type=int, default=0, metavar="N", help="also follow links on the same site, up to N pages for each address")
    a = ap.parse_args(argv)
    try:
        return _run(a)
    except urllib.error.HTTPError as e:   # the server said no: show its reason, not a traceback
        try:
            why = json.loads(e.read()).get("error", "")
        except ValueError:
            why = ""
        hint = " (leaktrace notice --server ...)" if "privacy notice" in why else ""
        print(f"REFUSED by server ({e.code}): {why}{hint}", file=sys.stderr)
        return 1
    except WitnessError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    except (fetch.Refusal, watch.Trouble) as e:
        raise SystemExit(f"REFUSED: {e}") from None
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as e:     # server away, file missing or not JSON: no traceback
        print(f"NOT DONE: {e}", file=sys.stderr)
        return 1


def _ask(a, timeout: float = 60):
    return lambda m, path, b=None: _http(a.server, _token("LEAKTRACE_TOKEN"), m, path, b, timeout=timeout)


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def _open_plain(a) -> tuple[dict, bytes]:
    got = _http(a.server, _token("LEAKTRACE_TOKEN"), "GET", f"/files/{urllib.parse.quote(a.doc, safe='')}")
    return got, base64.b64decode(got["content_b64"])


def _cosign(a) -> int:
    from .pqcore import MLDSASigner
    from .witness_state import open_witness
    signer = MLDSASigner(seed=_seed(Path(a.keys), a.name))
    admin = os.environ.get("LEAKTRACE_ADMIN_TOKEN", "")
    http = lambda m, p, b: _http(a.server, admin, m, p, b)
    # a witness that starts again with --register is known already
    if a.register and signer.public_key().hex() not in {w["public_key"] for w in http("GET", "/trust", None)["witnesses"]}:
        http("POST", "/witnesses", {"alg": signer.alg, "public_key": signer.public_key().hex(), "label": a.name})
    w = open_witness(Path(a.keys), a.name, signer, http("GET", "/log/key", None))
    try:
        print(json.dumps(cosign_remote(a.server, w, http)), flush=True)
        _notes(a, w)
    finally:
        if w.unproven:
            print(f"WARNING: this log could not show that two of its signed states belong together; both are kept in "
                  f"{Path(a.keys) / (a.name + '.state.json')}", file=sys.stderr)
        if w.evidence:
            print(f"WARNING: this log has shown two histories; both signed heads are kept in "
                  f"{Path(a.keys) / (a.name + '.state.json')}", file=sys.stderr)
    return 0


def _notes(a, w=None) -> None:
    """Tell the other witnesses what this one saw, and compare it with what they saw."""
    from .pqcore import MLDSASigner
    from .witness import NoteError
    from .witness_state import compare, open_witness, places, share
    if not a.share and not a.compare:
        return
    if w is None:
        w = open_witness(Path(a.keys), a.name, MLDSASigner(seed=_seed(Path(a.keys), a.name)), _http(a.server, "", "GET", "/log/key"))
    own = None
    if a.share:
        try:
            own = share(w, a.name, a.share)
        except OSError as e:
            print(f"the note was not written: {e}", file=sys.stderr, flush=True)

    def prove(first: int, second: int):
        try:
            return [bytes.fromhex(p) for p in _http(a.server, "", "GET", f"/log/consistency?first={first}&second={second}")["proof"]]
        except urllib.error.HTTPError as e:
            if e.code >= 500 or e.code == 429:
                raise
            return None         # the server says it has no such state, although it signed it
    told = a.__dict__.setdefault("told", {})
    for place in places(a.compare, own):
        try:
            said = compare(w, place, prove, time.time())
        except (NoteError, OSError) as e:
            said = f"NOT COMPARED with {place}: {e}"
        if told.get(place) != said:         # with --every: only what is new
            print(said, flush=True)
            told[place] = said
    w.save(w)       # whose key signed the first note from each place


def _give_halves(a, signer, state: dict, save) -> None:
    """The witness's half of the key to sealed documents (sealed.py), after its own checks."""
    from . import sealed
    from .pqcore import Recipient
    from .witness_state import open_witness
    w = open_witness(Path(a.keys), a.name, signer, _http(a.server, "", "GET", "/log/key"))
    box = Recipient(seed=_seed(Path(a.keys), a.name + ".box-1") + _seed(Path(a.keys), a.name + ".box-2"))
    done, refused = sealed.witness_turn(signer, box, w, state, save, lambda b: _http(a.server, "", "POST", "/sealed/witness", b))
    for why in refused:
        print(f"REFUSED: {why}", file=sys.stderr, flush=True)
    if done:
        print(f"gave this witness's half for {done} release(s) of sealed documents", flush=True)


def _draw(a) -> int:
    """The witness's second task: draw the wordings of personal copies and compare found copies with what it drew (personal.py).
    Whatever goes wrong here is said, but never keeps the witness from signing the log. Returns how much was done for personal copies:
    a new comparison needs another round, when the log holds its number."""
    from . import personal
    from .accusation import AccusationError
    from .pqcore import MLDSASigner
    from .receipts import key_id
    from .witness_state import open_witness
    signer, done = MLDSASigner(seed=_seed(Path(a.keys), a.name)), 0
    state, save = personal.witness_state(Path(a.keys), a.name, _seed(Path(a.keys), a.name))
    witness = lambda: open_witness(Path(a.keys), a.name, signer, _http(a.server, "", "GET", "/log/key"))
    for what, go in (("sealed documents: no half given", lambda: _give_halves(a, signer, state, save)),
                     ("personal copies: nothing drawn", lambda: personal.witness_turn(signer, key_id(signer.alg, signer.public_key()), witness(), state, save,
                                                                                      lambda b: _http(a.server, "", "POST", "/personal/witness", b)))):
        try:
            done = go() or 0
        except AccusationError as e:
            print(f"REFUSED: {e}", file=sys.stderr, flush=True)
        except urllib.error.HTTPError as e:
            if e.code != 404:       # a server from before this existed
                print(f"{what}: {e.read().decode('utf-8', 'replace')[:300]}", file=sys.stderr, flush=True)
        except WitnessError:        # the log itself is not what it should be: that does end it
            raise
        except Exception as e:  # noqa: BLE001 (whatever the server sent: the log is signed all the same)
            print(f"{what}: {e!r}", file=sys.stderr, flush=True)
    return done


def _keep_signing(a, wait=time.sleep) -> int:
    """A witness that looks again every few seconds, so that key requests do not wait for somebody to sign by hand.
    A log that shrank or shows two histories ends it: that needs a person."""
    from .witness import WitnessError
    every, seen, noted = max(5, a.every), None, 0.0
    print(f"witness {a.name} looks every {every} seconds and signs when the log has grown; Ctrl+C ends it", flush=True)
    while True:
        try:
            size = _http(a.server, "", "GET", "/log")["size"]
            if size != seen:
                _cosign(a)
                a.register, seen, noted = False, size, time.monotonic()
            elif time.monotonic() - noted > 60:     # the others may have written something new
                noted = time.monotonic()
                _notes(a)
            _draw(a)        # in every round: a person may be waiting although the log has not grown since the last try
        except WitnessError as e:
            print(f"REFUSED: {e}. This witness signs nothing more until somebody has looked into it.", file=sys.stderr)
            return 1
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as e:        # the server is away or busy: look again later. A refusal (wrong token) will not get better
            if isinstance(e, urllib.error.HTTPError) and e.code < 500 and e.code != 429:
                raise
            print(f"not signed: {e}", file=sys.stderr, flush=True)
        try:
            wait(every)
        except KeyboardInterrupt:
            return 0



def _add(a) -> int:
    """Protect a file from this computer. With --sealed the server never sees what is in it."""
    from . import sealed
    from .extract import Unreadable, text_of
    from .leakwatch import Index
    content, note = a.file.read_bytes(), ""
    about = {"doc_id": a.doc, "title": a.title or a.doc, "roles": a.role, "filename": a.file.name}
    http = lambda m, path, b=None: _http(a.server, _token("LEAKTRACE_ADMIN_TOKEN"), m, path, b)
    if not a.sealed:
        got = http("POST", "/documents", about | {"content_b64": base64.b64encode(content).decode()})
        note = got.get("note", "")
    else:
        if not Path(a.trust).exists():
            raise SystemExit(f"no {a.trust}: run leaktrace trust once, compare the witness keys with the people who run them, then try again")
        known = {w["key_id"]: (w["alg"], bytes.fromhex(w["public_key"])) for w in json.loads(Path(a.trust).read_text(encoding="utf-8"))["witnesses"]}
        prints = []
        try:
            if a.no_fingerprints:
                raise ValueError("no fingerprints were made, as you asked")
            ix = Index()
            ix.register(a.doc, text_of(content, ocr=True))
            prints = ix.export()[a.doc]
        except (Unreadable, ValueError) as e:
            note = str(e)
        got = http("POST", "/sealed", about | sealed.seal(a.doc, content, http("GET", "/sealed/witnesses")["witnesses"], known) | {"prints": prints})
    print(json.dumps(got) + (f"\ncopies of it cannot be recognised: {note}" if note else ""))
    return 0




def _mail(a, http) -> int:
    from .device import safe_name, save_from_mail
    when = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
    if a.people:
        print("\n".join(f"{p['address']}\t{p['name']}" for p in http("GET", "/mail/people")["people"]))
    elif a.to and a.seal:
        if not a.keys:
            raise SystemExit("a sealed message needs your keys: --keys FOLDER")
        got = http("POST", "/mail", fetch.seal_mail(http, Path(a.keys), a.to, a.subject, a.text, [(f.name, f.read_bytes()) for f in a.file], _say))
        print(f"sent sealed as message {got['id']}; the server cannot read it and has not compared it")
    elif a.to:
        got = http("POST", "/mail", {"to": a.to, "subject": a.subject, "text": a.text, "files": [
            {"name": f.name, "content_b64": base64.b64encode(f.read_bytes()).decode()} for f in a.file]})
        print(f"sent as message {got['id']}")
    elif a.read is not None:
        m = http("GET", f"/mail/{a.read}")
        if m["sealed"]:
            if not a.keys:
                raise SystemExit("this message is sealed; add --keys FOLDER with your keys")
            m = fetch.unseal_mail(http, Path(a.keys), m, _say)
        print(f"From: {m['from']['name']} <{m['from']['address']}>\nTo: {', '.join(p['address'] for p in m['to'])}\n"
              f"Sent: {when(m['at'])}\nSubject: {m['subject']}\n\n{m['text']}\n")
        for f in m["files"]:
            print(f"File {f['n']}: {f['name']} ({f['size']} bytes)" + (" - holds a protected document; saving it is recorded" if f["protected"] else "")
                  + (f" - NOT checked: {f['note']}" if f["note"] else ""))
            if a.save:
                a.save.mkdir(parents=True, exist_ok=True)
                got = f if "content_b64" in f else http("GET", f"/mail/{a.read}/files/{f['n']}")
                path = next(p for i in range(1000) if not (p := a.save / (f"{i}-" * bool(i) + safe_name(got["filename"]))).exists())
                save_from_mail(path, base64.b64decode(got["content_b64"]))
                print(f"  saved as {path}")
    elif a.delete is not None:
        http("POST", f"/mail/{a.delete}/delete", {})
        print("deleted from your mail")
    else:
        got = http("GET", f"/mail?box={'sent' if a.sent else 'inbox'}")
        print(f"{got['address']}, {got['unread']} unread")
        for m in got["messages"]:
            who = ", ".join(p["address"] for p in m["to"]) if a.sent else m["from"]["address"]
            print(f"{m['id']}\t{'NEW ' if m['unread'] else ''}{when(m['at'])}\t{who}\t{m['subject']}\t{len(m['files'])} file(s)")
    return 0


def _verify_package(a) -> int:
    from . import verify as offline
    load = lambda p: json.loads(Path(p).read_text(encoding="utf-8")) if p else None      # noqa: E731
    data = a.package.read_bytes()
    try:
        if data.startswith(offline.SEALED) and a.keys:
            data = offline.unseal(data, fetch.my_keys(a.keys)[1])
        report = offline.check(data, load(a.trust), load(a.pins), a.k, dates=load(a.dates))
    except offline.NotAPackage as e:
        print(f"NOTHING CHECKED: {e}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=1) if a.json else offline.text(report))
    return 1 if any(p["result"] == offline.FAILED for p in report["checks"]) else 0


def _verify_notice(a) -> int:
    from datetime import datetime, timezone

    from . import notice, webwatch
    texts = None
    if a.page:
        got, why = webwatch.texts(webwatch.Reply(200, a.page.read_bytes()))
        if not got:
            print(f"The page cannot be read: {why}", file=sys.stderr)
        texts = [t for t, _ in got]
    try:
        uploaded = datetime.fromisoformat(a.uploaded) if a.uploaded else None
        proof = notice.load(a.notice.read_bytes())
    except ValueError as e:
        print(f"NOTHING CHECKED: {e}", file=sys.stderr)
        return 2
    trust = json.loads(Path(a.trust).read_text(encoding="utf-8")) if Path(a.trust).exists() else None
    report = notice.check(proof, texts, trust, a.k, uploaded and (uploaded if uploaded.tzinfo else uploaded.replace(tzinfo=timezone.utc)).timestamp())
    print(json.dumps(report, indent=1) if a.json else notice.text(report))
    return 1 if any(p["result"] == "failed" for p in report["points"]) else 0


def _run(a) -> int:
    if a.cmd == "trust":
        got = _http(a.server, "", "GET", "/trust")
        old = Path(a.out)
        had = json.loads(old.read_text(encoding="utf-8")) if old.exists() else {}
        got = had | got if all(had[x] == got[x] for x in had.keys() & got.keys()) else got     # "people" is written by hand; "renewal" is new
        if any(had[x] != got.get(x) for x in had):
            # pinning: a changed key is exactly what this file is there to catch
            print(f"REFUSED: the server's keys differ from {a.out}; check why before replacing it", file=sys.stderr)
            return 1
        _write(a.out, got)
        print(f"pinned {len(got['witnesses'])} witness key(s) in {a.out}")
    elif a.cmd == "release":
        got = _http(a.server, _token("LEAKTRACE_ADMIN_TOKEN"), "POST", "/releases",
                    {"doc_id": a.doc, "account_id": a.account, "session_id": a.session or f"cli-{int(time.time())}"})
        if a.out:
            _write(a.out, got["receipt"])
        print(json.dumps({"log_index": got["log_index"]}))
    elif a.cmd == "cosign":
        return _keep_signing(a) if a.every else _cosign(a) or (_draw(a) and (_cosign(a) or _draw(a)) and 0) or 0
    elif a.cmd == "protect-keys":
        from .keystore import protect
        done = protect(Path(a.keys))
        print(f"encrypted: {', '.join(done)}" if done else "no plain key files left")
    elif a.cmd == "records":
        return _records(a)
    elif a.cmd in ("backup", "restore"):
        return _backup(a)
    elif a.cmd == "request":
        _write(a.out, _http(a.server, _token("LEAKTRACE_ADMIN_TOKEN"), "GET", f"/releases/{a.index}/request"))
        print(f"wrote {a.out}")
    elif a.cmd == "package":
        got = _http(a.server, os.environ.get("LEAKTRACE_TOKEN") or _token("LEAKTRACE_ADMIN_TOKEN"), "POST", "/forensics/package",
                    {"finding": a.finding, "doc": a.doc, "person": a.person, "copy": a.copy, "to": a.to})
        from .device import safe_name
        out = a.out or Path(safe_name(got["filename"]))
        if out.exists():
            raise SystemExit(f"{out} exists already")
        out.write_bytes(base64.b64decode(got["content_b64"]))
        print(f"wrote {out} with {got['entries']} log entries\nSHA-384 {got['sha384']}")
        for x in got["left_out"]:
            print(f"left out: {x}")
    elif a.cmd == "pins":
        from . import pins
        from .receipts import key_id
        log = json.loads(Path(a.trust).read_text(encoding="utf-8"))["log"]
        stores = pins.from_env(os.environ)
        if not stores:
            raise SystemExit("set LEAKTRACE_CLOUDFLARE_D1 and LEAKTRACE_CLOUDFLARE_TOKEN, or LEAKTRACE_MONGODB (docs/SERVICES.md); a key that may only read is enough")
        got = pins.fetch(stores, key_id(log["alg"], bytes.fromhex(log["public_key"])).hex())
        _write(a.out, got)
        print(f"wrote {len(got)} pin(s) to {a.out}")
    elif a.cmd == "verify" and a.package:
        return _verify_package(a)
    elif a.cmd == "verify" and a.notice:
        return _verify_notice(a)
    elif a.cmd == "verify":
        why = verify(json.loads(Path(a.trust).read_text(encoding="utf-8")),
                     json.loads(Path(a.request).read_text(encoding="utf-8")), a.k)
        print("VALID: receipt signed, head witnessed, release included in the log" if why is None else f"INVALID: {why}")
        return 0 if why is None else 1
    elif a.cmd == "keys":
        _own_keys(a)
    elif a.cmd == "open":
        got, content = fetch.open_document(_ask(a), Path(a.keys), a.doc, _say) if a.keys else _open_plain(a)
        Path(a.out).write_bytes(content)
        _write(a.out + ".receipt.json", got["receipt"])
        print(f"wrote {a.out} (receipt at log index {got['receipt']['log_index']})")
    elif a.cmd == "notice":
        from .privacy import as_text
        n = _http(a.server, _token("LEAKTRACE_TOKEN"), "GET", "/notice")
        print(f"{n['title']} (version {n['version']})\n\n{as_text(n)}\n")
        if a.answer:
            _http(a.server, _token("LEAKTRACE_TOKEN"), "POST", "/notice/answer", {"version": n["version"], "answer": a.answer})
        print("Your answer: " + (a.answer or n["answer"] or "none yet; add --answer agreed or --answer declined"))
    elif a.cmd == "report":
        token = os.environ.get("LEAKTRACE_TOKEN") or _token("LEAKTRACE_ADMIN_TOKEN")
        files = [f for p in a.paths for f in (sorted(p.rglob("*")) if p.is_dir() else [p]) if not f.is_dir()]
        matched = failed = 0
        for f in files:
            try:
                got = _http(a.server, token, "POST", "/findings/reported",
                            {"content_b64": base64.b64encode(f.read_bytes()).decode(), "source": a.source}, timeout=240)
            except (OSError, ValueError) as e:      # one bad file must not stop the rest; the server's refusal is one too
                print(f"{f}: NOT handed in ({e})", file=sys.stderr)
                failed += 1
                continue
            matched += bool(got["matches"])
            print(f"{f}: {'matches ' + (', '.join(got.get('doc_ids', [])) or 'a protected document') if got['matches'] else 'no match'}"
                  + (f"; {got['unreadable']}" if "unreadable" in got else ""))
        print(json.dumps({"files": len(files), "matched": matched, "not_handed_in": failed}))
        return 1 if failed else 0
    elif a.cmd == "add":
        return _add(a)
    elif a.cmd == "mail":
        return _mail(a, lambda m, p, b=None: _http(a.server, _token("LEAKTRACE_TOKEN"), m, p, b, timeout=240))
    elif a.cmd == "scan":
        from .webwatch import Visitor, scan_to_server
        token = _token("LEAKTRACE_ADMIN_TOKEN")
        lines = Path(a.urls).read_text(encoding="utf-8").splitlines()
        urls = [u.strip() for u in lines if u.strip() and not u.startswith("#")]
        sent, why = scan_to_server(urls, Visitor(), lambda m, p, b: _http(a.server, token, m, p, b), int(time.time()), a.follow)
        for url, reason in why.items():
            print(f"{url}: not read ({reason})", file=sys.stderr)
        print(json.dumps({"urls": len(urls), "findings": len(sent), "not_read": len(why)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
