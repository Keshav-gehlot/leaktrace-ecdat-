"""Tell the security team about a new finding: a chat or incident webhook, a mail, or both.

    LEAKTRACE_ALERT_URL         incoming-webhook address (anything that takes {"text": "..."})
    LEAKTRACE_RESEND_KEY        API key of Resend, which sends the mail
    LEAKTRACE_ALERT_MAIL_TO     who gets it, separated by commas
    LEAKTRACE_ALERT_MAIL_FROM   an address on a domain you verified at Resend; without it Resend's own
                                test sender is used, which only reaches the owner of the Resend account

The address and the key work like passwords, so they are never printed. The message leaves the
server for another company's service, so it names the document ID and the alert's number and
nothing about a person: who it is about, the file name and the place are read in the console,
where every look is logged.
"""

from __future__ import annotations

import json
import queue
import secrets
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from urllib.parse import urlsplit

WHERE = {"finding.device": "on a device", "finding.public": "on a public page",
         "finding.mail": "in mail sent to somebody outside", "finding.drive": "in a Drive file that people outside can open", "finding.reported": "in a file that was handed in",
         "finding.screen": "in a picture of a page that may only be looked at",
         "mail.blocked": "in LeakTrace's own mail", "records.broken": "in the database"}
RESEND = "https://api.resend.com/emails"
Alert = Callable[[str, str, int], None]


def message(kind: str, doc_id: str, index: int) -> str:
    if kind == "records.broken":
        return (f"LeakTrace: something in the server's database was changed outside LeakTrace (alert {index}). "
                "Please look at it in the console, in the Audit workspace.")
    if kind == "mail.blocked":
        return (f"LeakTrace: a message with a possible copy of protected document {doc_id} was not delivered, because somebody it was "
                f"addressed to may not open it (alert {index}). Please check it in the console. This can be a mistake.")
    return (f"LeakTrace: a possible copy of protected document {doc_id} was found {WHERE[kind]} (alert {index}). "
            "Please check it in the console. A match is a lead, not proof of a leak.")


def _post(url: str, body: bytes, headers: Mapping[str, str] = {}) -> None:
    req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "LeakTrace", **headers})
    with urllib.request.urlopen(req, timeout=10):  # noqa: S310 (scheme checked in webhook(), fixed in mail())
        pass


def _in_background(prepare: Callable[[str, str, int], Callable[[], None]], wait: float) -> Alert:
    """A function that hands a finding to a background thread, so a slow service never holds up the server."""
    waiting: queue.Queue[tuple[str, str, int]] = queue.Queue(maxsize=1000)

    def run() -> None:
        while True:
            alert = waiting.get()
            deliver = prepare(*alert)
            for attempt in range(3):
                try:
                    deliver()
                    break
                except Exception as e:  # the alert stays in the console; the address must not reach a log
                    if attempt == 2:
                        why = type(e).__name__ + (f" {e.code}" if hasattr(e, "code") else "")
                        print(f"alert {alert[2]} could not be sent ({why}); it is in the console", file=sys.stderr)
                    else:
                        time.sleep(wait * (attempt + 1))
            waiting.task_done()

    threading.Thread(target=run, daemon=True).start()

    def send(kind: str, doc_id: str, index: int) -> None:
        try:
            waiting.put_nowait((kind, doc_id, index))
        except queue.Full:
            print(f"alert {index} was not sent: too many are waiting; it is in the console", file=sys.stderr)
    send.waiting = waiting
    return send


def webhook(url: str, post: Callable[[str, bytes], None] = _post, wait: float = 5) -> Alert:
    u = urlsplit(url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")):
        raise ValueError("LEAKTRACE_ALERT_URL must start with https://")
    return _in_background(lambda *a: lambda: post(url, json.dumps({"text": message(*a)}).encode()), wait)


def mail(key: str, to: str, sender: str = "", post: Callable[[str, bytes, dict], None] = _post, wait: float = 5) -> Alert:
    people = [a.strip() for a in to.split(",") if a.strip()]
    if not key or not people or len(people) > 50 or not all("@" in a for a in people):
        raise ValueError("mail alerts need LEAKTRACE_RESEND_KEY and one to 50 addresses in LEAKTRACE_ALERT_MAIL_TO")

    def prepare(kind: str, doc_id: str, index: int) -> Callable[[], None]:
        body = json.dumps({"from": sender or "LeakTrace <onboarding@resend.dev>", "to": people,
                           "subject": f"LeakTrace alert {index}: please check", "text": message(kind, doc_id, index)}).encode()
        # the same key on every try: a mail that did go out is not sent twice
        headers = {"Authorization": f"Bearer {key}", "Idempotency-Key": secrets.token_hex(16)}
        return lambda: post(RESEND, body, headers)
    return _in_background(prepare, wait)


def from_env(env: Mapping[str, str]) -> Alert | None:
    senders = []
    if url := env.get("LEAKTRACE_ALERT_URL", "").strip():
        senders.append(webhook(url))
    if env.get("LEAKTRACE_RESEND_KEY", "").strip() or env.get("LEAKTRACE_ALERT_MAIL_TO", "").strip():
        senders.append(mail(env.get("LEAKTRACE_RESEND_KEY", "").strip(), env.get("LEAKTRACE_ALERT_MAIL_TO", ""),
                            env.get("LEAKTRACE_ALERT_MAIL_FROM", "").strip()))

    def send(*alert) -> None:
        for s in senders:
            s(*alert)
    return send if senders else None
