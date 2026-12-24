"""The phone's cryptography (android/…/Crypto.java and phone_crypto.py) on this computer: NIST's vectors, and the app's own tests against the real server.

Needs a JDK and Bouncy Castle's jar, the one named in android/app/build.gradle.kts:
    LEAKTRACE_TEST_BC=bcprov-jdk18on-1.83.jar pytest tests/test_phone_crypto.py
"""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_fetch import net  # noqa: F401  (the fixture)

ROOT = Path(__file__).resolve().parent.parent
JAR = os.environ.get("LEAKTRACE_TEST_BC", "")
PHONE = ROOT / "android/app/src/main"
QUIET = {k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")}


@pytest.fixture(scope="module")
def classes(tmp_path_factory):
    if not JAR or not shutil.which("javac"):
        pytest.skip("set LEAKTRACE_TEST_BC to Bouncy Castle's jar; needs a JDK")
    out = tmp_path_factory.mktemp("classes")
    subprocess.run(["javac", "-d", str(out), "-cp", JAR, str(PHONE / "java/org/leaktrace/agent/Crypto.java"), str(ROOT / "tests/phone/Harness.java")], check=True, env=QUIET)
    (out / "on_a_phone.py").write_text(f"import sys\nsys.path[:0] = [{str(PHONE / 'python')!r}, {str(ROOT / 'tests/phone')!r}]\nimport phone_crypto\n", encoding="utf-8")
    return out


@pytest.mark.parametrize("which", ["test_pqcore.py", "test_fetch.py", "test_watch.py"])
def test_the_shared_code_works_on_the_phone_s_cryptography(classes, which):
    env = QUIET | {"LEAKTRACE_PHONE_CLASSES": f"{classes}{os.pathsep}{JAR}", "PYTHONPATH": f"{classes}{os.pathsep}{ROOT / 'src'}", "PYTEST_ADDOPTS": ""}
    env.pop("LEAKTRACE_TEST_PG", None)
    got = subprocess.run([sys.executable, "-m", "pytest", "-p", "on_a_phone", "-p", "no:xdist", "-q", str(ROOT / "tests" / which)], capture_output=True, text=True, env=env, cwd=ROOT, timeout=300)
    assert got.returncode == 0, got.stdout[-3000:] + got.stderr[-2000:]
    assert re.search(r"\d+ passed", got.stdout)


def test_the_jar_is_the_one_the_app_is_built_with():
    if not JAR:
        pytest.skip("no jar given")
    assert re.search(r"bcprov-jdk18on:([\d.]+)", (ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8"))[1] in Path(JAR).name


# --- the app's Python as it is packed: only the files build.gradle.kts names, called through bridge.py as the screens do ---
def packed() -> set[str]:
    named = re.search(r'from\("../../src/leaktrace"\) \{(.*?)\n    \}', (ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8"), re.S)[1]
    return set(re.findall(r'"(\w+)\.py"', named))


def test_every_file_a_packed_file_needs_is_packed_too():
    have, need = packed(), {}
    for name in have:
        for n in ast.walk(ast.parse((ROOT / "src/leaktrace" / f"{name}.py").read_text(encoding="utf-8"))):
            if isinstance(n, ast.ImportFrom) and n.level == 1:
                for m in [n.module] if n.module else [a.name for a in n.names if a.name != "__version__"]:
                    need.setdefault(m, set()).add(name)
    # what is left is reached on the server only: the gate's side of key requests, and codes on photographed pages
    assert {m: by for m, by in need.items() if m not in have} == {"keyrequests": {"personal", "sealed"}, "screencode": {"extract"}}


@pytest.fixture
def phone(classes, tmp_path):
    app = tmp_path / "app"
    (app / "leaktrace").mkdir(parents=True)
    for name in packed():
        shutil.copy(ROOT / "src/leaktrace" / f"{name}.py", app / "leaktrace" / f"{name}.py")
    for name in ("bridge.py", "phone_crypto.py"):
        shutil.copy(PHONE / "python" / name, app / name)
    (app / "main.py").write_text(
        "import sys, json\n"
        "for m in ('PIL', 'pypdfium2'): sys.modules[m] = None\n"            # the phone has none of these
        "import bridge\n"
        "for line in sys.stdin:\n    print(bridge.run(*json.loads(line)), flush=True)\n", encoding="utf-8")
    env = QUIET | {"LEAKTRACE_PHONE_CLASSES": f"{classes}{os.pathsep}{JAR}", "PYTHONPATH": f"{app}{os.pathsep}{ROOT / 'tests/phone'}"}
    run = subprocess.Popen([sys.executable, "-P", str(app / "main.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env, cwd=tmp_path)

    def do(what: str, arg="", home: str = "home"):
        run.stdin.write(json.dumps([str(tmp_path / home), what, arg if isinstance(arg, str) else json.dumps(arg)]) + "\n")
        run.stdin.flush()
        return json.loads(run.stdout.readline())
    yield do
    run.stdin.close()
    run.wait(20)


def _value(got: dict):
    assert got["ok"], got["error"]
    return got["value"]


@pytest.fixture
def on(net, phone):
    """Asha's phone, connected."""
    from test_central import ADMIN, call
    code = call(net.url, "/devices", ADMIN, "POST", {"account_id": net.who["Asha"], "label": "phone"})[1]["code"]
    _value(phone("agree", _value(phone("enrol", code))["version"]))
    return phone


def test_the_phone_signs_for_a_document_and_keeps_the_receipt(net, on, tmp_path):
    from test_fetch import TEXT
    out = tmp_path / "opened"
    number = _value(on("open", {"doc": "PLAN / 1", "path": str(out)}))
    assert out.read_text() == TEXT and net.db.q("SELECT count(*) FROM recipient_keys WHERE account_id=?", (net.who["Asha"],))[0][0] == 1
    got = _value(on("receipts"))
    assert [(r["number"], r["state"]) for r in got["receipts"]] == [(number, "In the log")] and not got["trouble"]
    _value(on("copy", {"from": str(number), "path": str(out)}))
    assert json.loads(out.read_text())["log_index"] == number
    kept = sorted((tmp_path / "home" / "my-keys").glob("*.seed*"))
    assert [p.suffix for p in kept] == [".phone"] * 3 and all(p.read_bytes().startswith(b"locked") for p in kept)


def test_the_phone_reads_sealed_mail_seals_its_own_and_hands_its_keys_on(net, on, tmp_path):
    from test_central import POLICY
    net.set_policy(POLICY | {"sealed": True})
    _value(on("agree", _value(on("notice"))["version"]))
    ben = net.app["Ben"]
    ben.agree(ben.notice()["version"])
    _value(on("back_up", {"phrase": "a long enough phrase", "path": str(tmp_path / "k.json")}))      # makes the keys
    to = {p["name"]: p["address"] for p in ben.people()}
    f = tmp_path / "a.txt"
    f.write_text("in the file")
    n = ben.send_mail([to["Asha"]], "Shut", "for you only", [("a.txt", f)], seal=True)
    m = _value(on("mail_read", str(n)))
    assert (m["subject"], m["text"], m["files"][0]["name"]) == ("Shut", "for you only", "a.txt") and "content_b64" not in m["files"][0]
    assert _value(on("mail_file", {"id": n, "n": 0, "sealed": True, "path": str(tmp_path / "out")})) == "a.txt" and (tmp_path / "out").read_text() == "in the file"
    assert _value(on("mail_forms")) == [True, False]
    n = _value(on("mail_send", {"to": to["Ben"], "subject": "Back", "text": "also shut", "files": [], "seal": True}))
    assert ben.read_mail(n)["text"] == "also shut"
    # the keys go to a second phone
    from test_central import ADMIN, call
    code = call(net.url, "/devices", ADMIN, "POST", {"account_id": net.who["Asha"], "label": "new phone"})[1]["code"]
    _value(on("agree", _value(on("enrol", code, "second"))["version"], "second"))
    assert "passphrase is not right" in on("bring", {"phrase": "not the right phrase", "path": str(tmp_path / "k.json")}, "second")["error"]
    assert "signs with them" in _value(on("bring", {"phrase": "a long enough phrase", "path": str(tmp_path / "k.json")}, "second"))
    assert _value(on("mail_read", str(n), "second"))["text"] == "also shut"


def test_the_phone_shows_data_requests_and_a_new_key(net, on, tmp_path):
    kinds = _value(on("kinds"))
    assert [k for k, _ in kinds] == ["access", "correct", "erase", "object", "complaint"]
    _value(on("ask", "correct my name is wrong"))
    assert [(r["kind"], r["text"]) for r in net.privacy_requests()] == [("correct", "my name is wrong")]
    words = _value(on("data"))
    _value(on("data_file", {"path": str(tmp_path / "all.json")}))
    assert "my name is wrong" in words and json.loads((tmp_path / "all.json").read_text())["name"] == "Asha"
    (tmp_path / "Download").mkdir()
    s = _value(on("check", {"roots": [str(tmp_path / "Download")], "now": True}))
    assert s["state"] == "running" and s["news"] == [] and _value(on("state"))["log"].startswith("Nothing changed")
