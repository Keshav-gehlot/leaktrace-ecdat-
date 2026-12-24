"""A stand-in for Google's sign-in, Gmail and Drive, with only what connect.py asks for. Nothing here talks to Google."""
import base64
import json
from email.message import EmailMessage
from urllib.parse import parse_qs, urlsplit


def message(to="", cc="", bcc="", text="", files=(), subject="Hello"):
    m = EmailMessage()
    m["From"], m["Subject"], m["Date"] = "asha@example.org", subject, "Wed, 23 Dec 2026 10:00:00 +0000"
    for name, value in (("To", to), ("Cc", cc), ("Bcc", bcc)):
        if value:
            m[name] = value
    m.set_content(text or "See you.")
    for name, data in files:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m


class Google:
    client = ("client-1.apps.googleusercontent.com", "client-secret")

    def __init__(self, clock):
        self.clock, self.asked, self.sent, self.files, self.changes = clock, [], {}, {}, []
        self.refresh, self.email, self.verified, self.scope, self.revoked = "refresh-1", "asha@example.org", True, None, []
        self.fail: dict[str, tuple[int, dict]] = {}     # part of an address: answer to give instead

    # --- what happens in the person's account
    def send(self, **m):
        i = f"m{len(self.sent) + 1}"
        self.sent[i] = (self.clock(), message(**m))
        return i

    def share(self, name, data, *who, kind="text/plain", mine=True):
        i = f"f{len(self.files) + 1}"
        self.files[i] = {"id": i, "name": name, "mimeType": kind, "size": str(len(data)), "ownedByMe": mine, "trashed": False,
                         "permissions": [{"type": "user", "emailAddress": self.email}], "data": data}
        self.open_to(i, *who)
        return i

    def open_to(self, i, *who):
        self.files[i]["permissions"] = [{"type": "user", "emailAddress": self.email}] + [
            {"type": "anyone"} if w == "anyone" else {"type": "domain", "domain": w} if "@" not in w else {"type": "user", "emailAddress": w} for w in who]
        self.changes.append(i)

    def edit(self, i, data):
        self.files[i]["data"] = data
        self.changes.append(i)

    def bin(self, i):
        self.files[i]["trashed"] = True
        self.changes.append(i)

    # --- the answers
    def paths(self):
        return [u for m, u in self.asked]

    def opened(self):
        """Which messages and files were really opened, not only listed."""
        return [u.split("/")[-1].split("?")[0] if "/export" not in u else u.split("/")[-2] for u in self.paths() if "format=raw" in u or "alt=media" in u or "/export" in u]

    def __call__(self, method, url, headers, body=None, limit=0):
        self.asked.append((method, url))
        u, form = urlsplit(url), {k: v[0] for k, v in parse_qs((body or b"").decode()).items()}
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        for part, (status, answer) in self.fail.items():
            if part in url:
                return status, json.dumps(answer).encode()
        if u.netloc == "oauth2.googleapis.com":
            return self._sign_in(u.path, form)
        if headers.get("Authorization") != "Bearer access-1":
            return 401, b"{}"
        got = self._gmail(u.path, q) if u.netloc == "gmail.googleapis.com" else self._drive(u.path, q)
        return (404, b"{}") if got is None else (200, got if isinstance(got, bytes) else json.dumps(got).encode())

    def _sign_in(self, path, form):
        if path == "/revoke":
            self.revoked.append(form["token"])
            return 200, b"{}"
        if (form["client_id"], form["client_secret"]) != self.client:
            return 401, b'{"error": "invalid_client"}'
        if form["grant_type"] == "refresh_token":
            return (200, b'{"access_token": "access-1"}') if form["refresh_token"] == self.refresh else (400, b'{"error": "invalid_grant"}')
        self.exchanged = form
        claims = {"iss": "https://accounts.google.com", "aud": self.client[0], "email": self.email, "email_verified": self.verified}
        token = ".".join(base64.urlsafe_b64encode(json.dumps(x).encode()).decode().rstrip("=") for x in ({}, claims, {}))
        scope = self.scope or "openid email https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/drive.readonly"
        return 200, json.dumps({"access_token": "access-1", "refresh_token": self.refresh, "id_token": token, "scope": scope}).encode()

    def _gmail(self, path, q):
        name = path.split("/messages")[-1].strip("/")
        if not name:
            since = int(q["q"].split("after:")[1])
            ids = [i for i, (at, _) in self.sent.items() if at >= since]
            start = int(q.get("pageToken", 0))
            return {"messages": [{"id": i} for i in ids[start:start + 2]]} | ({"nextPageToken": str(start + 2)} if len(ids) > start + 2 else {})
        if name not in self.sent:
            return None
        at, m = self.sent[name]
        if q["format"] == "raw":
            return {"raw": base64.urlsafe_b64encode(m.as_bytes()).decode()}
        return {"payload": {"headers": [{"name": k, "value": m[k]} for k in ("To", "Cc", "Bcc") if m[k]]}, "internalDate": str(int(at) * 1000), "sizeEstimate": len(m.as_bytes())}

    def _drive(self, path, q):
        plain = lambda f: {k: v for k, v in f.items() if k != "data"}
        if path.endswith("/changes/startPageToken"):
            return {"startPageToken": str(len(self.changes))}
        if path.endswith("/changes"):
            new = self.changes[int(q["pageToken"]):]
            return {"newStartPageToken": str(len(self.changes)), "changes": [{"fileId": i, "removed": False, "file": plain(self.files[i])} for i in new]}
        if path.endswith("/files"):
            mine = [f for f in self.files.values() if f["ownedByMe"] and not f["trashed"]]
            start = int(q.get("pageToken", 0))
            return {"files": [plain(f) for f in mine[start:start + 2]]} | ({"nextPageToken": str(start + 2)} if len(mine) > start + 2 else {})
        f = self.files.get(path.split("/files/")[1].split("/")[0])
        return f and f["data"]
