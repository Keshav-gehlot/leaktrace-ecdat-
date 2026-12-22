"""What the Java side of the Android app calls: one function, text in and JSON text out."""
import json
import time

from leaktrace.device import Device, Refused
from leaktrace.privacy import as_text


def _notice(n: dict) -> dict:
    return {"title": n["title"], "text": as_text(n), "agree": n["agree"], "decline": n["decline"], "version": n["version"]}


def _do(dev: Device, what: str, arg: str):
    if what == "state":
        saved = dev.saved_notice()
        return {"enrolled": dev.enrolled, "agreed": dev.agreed, "status": dev.status(),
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
        return json.dumps(dev.my_data(), indent=2, ensure_ascii=False)
    if what == "erase":
        return dev.ask("erase")
    if what == "check":
        # Android decides when a job runs (battery, network) and ends long ones, so stop before it does;
        # when the person pressed "Check now" the pauses that spare the battery are left out
        a = json.loads(arg)
        return dev.check(a["roots"], power=lambda: False, sleep=(lambda s: None) if a["now"] else time.sleep, limit=420)
    raise ValueError(what)


def run(home: str, what: str, arg: str = "") -> str:
    try:
        return json.dumps({"ok": True, "value": _do(Device(home), what, arg)})
    except (OSError, Refused, ValueError) as e:
        return json.dumps({"ok": False, "error": str(e)})
