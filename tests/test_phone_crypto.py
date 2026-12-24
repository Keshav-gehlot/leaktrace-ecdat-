"""The phone's cryptography (android/…/Crypto.java and phone_crypto.py) on this computer: NIST's vectors, and the app's own tests against the real server.

Needs a JDK and Bouncy Castle's jar, the one named in android/app/build.gradle.kts:
    LEAKTRACE_TEST_BC=bcprov-jdk18on-1.83.jar pytest tests/test_phone_crypto.py
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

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
