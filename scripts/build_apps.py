"""Build the programs people run without Python, for the system this runs on, into release/.

    python scripts/build_apps.py

leaktrace (server, console and commands) and LeakTrace-Agent (the device app). PyInstaller cannot
build for another system, so the Windows files come from Windows; .github/workflows/build.yml
builds all three systems and the Android app. The programs are not signed by a known publisher:
Windows and macOS warn before the first start.
"""
import importlib.util
import os
import site
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "leaktrace"


def build(name: str, entry: Path, *options: str) -> None:
    icon = ROOT / "scripts" / ("icon.icns" if sys.platform == "darwin" else "icon.ico")
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--name", name, "--distpath", str(ROOT / "release"),
                    "--workpath", str(ROOT / "build" / "pyinstaller"), "--specpath", str(ROOT / "build" / "pyinstaller"),
                    "--paths", str(ROOT / "src"), "--icon", str(icon), *options, str(entry)], check=True)


def main() -> None:
    if sys.version_info < (3, 13):
        sys.exit("build with Python 3.13 or newer: laptops and phones connect with a kind of TLS older versions lack")
    if importlib.util.find_spec("PyInstaller") is None:
        subprocess.run([sys.executable, "-m", "pip", "install", "pyinstaller>=6.22"], check=True)
    # slh-dsa is compiled with mypyc; its helper module has a hashed name PyInstaller cannot see
    mypyc = [x for d in site.getsitepackages() for f in Path(d).glob("*__mypyc*") for x in ("--hidden-import", f.name.split(".")[0])]
    hidden = [x for m in ("leaktrace.demo", "leaktrace.smoke", "leaktrace.agent", "ecdat.__main__") for x in ("--hidden-import", m)]
    # the .py files go in as data too: the demo's last step scans LeakTrace's own source
    data = [x for f in ("*.py", "console.html", "chain3d.html") for x in ("--add-data", f"{SRC / f}{os.pathsep}leaktrace")]
    data += [x for d in ("three", "web") for x in ("--add-data", f"{SRC / d}{os.pathsep}leaktrace/{d}")]
    # PostgreSQL (Neon) and MongoDB are optional for people who run the source; the built server has both
    stores = ["--collect-all", "psycopg", "--collect-all", "psycopg_binary", "--collect-submodules", "pymongo", "--collect-submodules", "dns"]
    build("leaktrace", SRC / "__main__.py", "--onefile", "--console", *hidden, *mypyc, *data, *stores)
    # a macOS app is a folder (LeakTrace-Agent.app); elsewhere it is one file
    build("LeakTrace-Agent", SRC / "device_app.py", "--windowed", "--onedir" if sys.platform == "darwin" else "--onefile")
    for f in sorted((ROOT / "release").iterdir()):
        print("built", f)


if __name__ == "__main__":
    main()
