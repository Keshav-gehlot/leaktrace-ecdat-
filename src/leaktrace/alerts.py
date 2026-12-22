"""Tell the security team about a new finding: a short message to a chat or incident webhook.

Set LEAKTRACE_ALERT_URL to an incoming-webhook address (anything that takes {"text": "..."}). That
address works like a password, so it is never printed. The message leaves the server for another
company's service, so it names the document ID and the alert's number and nothing about a person:
who it is about, the file name and the place are read in the console, where every look is logged.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from urllib.parse import urlsplit

WHERE = {"finding.device": "on a device", "finding.public": "on a public page", "finding.reported": "in a file that was handed in"}


def message(kind: str, doc_id: str, index: int) -> str:
    return (f"LeakTrace: a possible copy of protected document {doc_id} was found {WHERE[kind]} (alert {index}). "
            "Please check it in the console. A match is a lead, not proof of a leak.")


def _post(url: str, body: bytes) -> None:
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10):  # noqa: S310 (scheme checked in webhook())
        pass


def webhook(url: str, post: Callable[[str, bytes], None] = _post, wait: float = 5) -> Callable[[str, str, int], None]:
    """A function that hands a finding to a background thread, so a slow service never holds up the server."""
    u = urlsplit(url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")):
        raise ValueError("LEAKTRACE_ALERT_URL must start with https://")
    waiting: queue.Queue[tuple[str, str, int]] = queue.Queue(maxsize=1000)

    def run() -> None:
        while True:
            kind, doc_id, index = waiting.get()
            body = json.dumps({"text": message(kind, doc_id, index)}).encode()
            for attempt in range(3):
                try:
                    post(url, body)
                    break
                except Exception as e:  # the alert stays in the console; the address must not reach a log
                    if attempt == 2:
                        print(f"alert {index} could not be sent ({type(e).__name__}); it is in the console", file=sys.stderr)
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
