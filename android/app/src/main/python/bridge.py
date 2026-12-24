"""What the Java side of the Android app calls: one function, text in and JSON text out."""
import base64
import json
import shutil
import time
from pathlib import Path

import phone_crypto  # noqa: F401  (before everything that uses cryptography)
from java import jarray, jbyte, jclass
from leaktrace import keystore, update, watch
from leaktrace.device import Device, Refused
from leaktrace.privacy import ASK, as_text


def _unlock(kept: bytes) -> bytes:
    try:
        return bytes(jclass("org.leaktrace.agent.Vault").unlock(jarray(jbyte)(kept)))
    except Exception as e:      # whatever Android's key store throws
        raise ValueError(f"The phone no longer opens your keys ({e}). Remove the app, install and connect it again, and bring your keys from a backup.") from e


keystore.guard = (lambda seed: bytes(jclass("org.leaktrace.agent.Vault").lock(jarray(jbyte)(seed))), _unlock)


def _notice(n: dict) -> dict:
    return {"title": n["title"], "text": as_text(n), "agree": n["agree"], "decline": n["decline"], "version": n["version"]}


def _do(dev: Device, what: str, arg: str):
    if what == "state":
        saved = dev.saved_notice()
        return {"enrolled": dev.enrolled, "agreed": dev.agreed, "status": dev.status(), "log": watch.brief(dev.home),
                "for": saved["sections"][0]["text"][0] if saved.get("sections") else "",
                "notice": as_text(saved) if saved.get("sections") else ""}
    if what == "enrol":
        return _notice(dev.enrol(arg))
    if what == "notice":
        dev.check([])           # first tells the server about a withdrawal it has not heard of yet
        return _notice(dev.notice())
    if what == "agree":
        return dev.agree(arg)
    if what == "stop":
        return dev.stop(arg)
    if what == "data":
        return dev.my_data()[0]
    if what == "data_file":
        Path(json.loads(arg)["path"]).write_text(dev.my_data()[1], encoding="utf-8")
        return None
    if what == "kinds":
        return list(ASK.items())
    if what == "ask":
        kind, _, text = arg.partition(" ")
        return dev.ask(kind, text)
    if what == "check":
        # Android decides when a job runs (battery, network) and ends long ones, so stop before it does;
        # when the person pressed "Check now" the pauses that spare the battery are left out
        a = json.loads(arg)
        return dev.check(a["roots"], power=lambda: False, sleep=(lambda s: None) if a["now"] else time.sleep, limit=420)
    if what == "update":            # the file of a newer version, if the server has one; Android checks who signed it
        folder = dev.home / "update"
        got, tries = update.from_server(dev, {"version": arg, "package": update.APK}, folder), update.Tries(folder)
        if got is None:
            (folder / update.APK).unlink(missing_ok=True)       # installed by now
        elif tries.may(got[2]):
            tries.count(got[2])
            return str(got[0])
        return None
    if what == "hand_in":           # files as for mail_send
        a = json.loads(arg)
        return dev.hand_in(a["text"], [(Path(f).name.partition(" ")[2], Path(f)) for f in a["files"]], a["source"])
    if what == "documents":
        return dev.documents()
    if what == "open":              # signed for and decrypted here; the content goes into the app's own cache until the person says where to
        a = json.loads(arg)
        content, receipt = dev.open_document(a["doc"])
        Path(a["path"]).write_bytes(content)
        return receipt
    if what == "receipts":
        return dev.receipts()
    if what == "settle":
        dev.settle()
        return dev.note(log=dev.watch())["log"]
    if what == "copy":              # a receipt, or what does not fit about the server, for the person to save
        a = json.loads(arg)
        shutil.copyfile(dev.home / "server.json" if a["from"] == "server" else dev.home / "receipts" / f"{int(a['from'])}.json", a["path"])
        return None
    # the person's own keys
    if what == "keys":
        return dev.key_id()
    if what == "back_up":
        a = json.loads(arg)
        name, content = dev.back_up_keys(a["phrase"])
        Path(a["path"]).write_text(content, encoding="utf-8")
        return name
    if what == "bring":
        a = json.loads(arg)
        return dev.bring_keys(Path(a["path"]).read_bytes(), a["phrase"])
    if what == "accept":
        return dev.accept_key(arg)
    if what == "look":              # the picture goes into a file in the app's own cache, the rest is the answer
        a = json.loads(arg)
        got = dev.page(a["doc"], a["session"], a["page"], a["width"])
        Path(a["path"]).write_bytes(base64.b64decode(got.pop("png_b64")))
        return got
    # LeakTrace's own mail
    if what == "mail":
        box, _, before = arg.partition("&before=")
        return dev.mail(box, int(before) if before else None)
    if what == "people":
        return dev.people()
    if what == "mail_forms":
        return dev.mail_forms()
    if what == "mail_read":
        m = dev.read_mail(int(arg))
        for f in m["files"]:        # of a sealed message; "mail_file" opens it again when one is wanted
            f.pop("content_b64", None)
        return m
    if what == "mail_delete":
        return dev.delete_mail(int(arg))
    if what == "mail_send":         # each file is kept as "<number> <its name>"
        a = json.loads(arg)
        return dev.send_mail(a["to"].replace(";", ",").split(","), a["subject"], a["text"],
                             [(Path(f).name.partition(" ")[2], Path(f)) for f in a["files"]], a["seal"])
    if what == "mail_file":         # into the app's own cache; the person then says where it goes
        a = json.loads(arg)
        if a["sealed"]:
            [f] = [f for f in dev.read_mail(a["id"])["files"] if f["n"] == a["n"]]
            name, content = f["name"], base64.b64decode(f["content_b64"])
        else:
            name, content = dev.mail_file(a["id"], a["n"])
        Path(a["path"]).write_bytes(content)
        return name
    raise ValueError(what)


def run(home: str, what: str, arg: str = "") -> str:
    try:
        return json.dumps({"ok": True, "value": _do(Device(home), what, arg)})
    except (OSError, Refused, ValueError) as e:
        return json.dumps({"ok": False, "error": str(e), "key": getattr(e, "key", "")})      # key: of somebody whose key is new (fetch.NewKey)
