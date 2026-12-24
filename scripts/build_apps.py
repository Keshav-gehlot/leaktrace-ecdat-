"""Build the programs people run without Python, for the system this runs on, into release/.

    python scripts/build_apps.py

leaktrace (server, console and commands) and LeakTrace-Agent (the device app). PyInstaller cannot
build for another system, so the Windows files come from Windows; .github/workflows/build.yml
builds all three systems and the Android app. Without a certificate the programs are not signed by a known
publisher, and Windows and macOS warn before the first start: docs/SIGNING.md. On a Mac LEAKTRACE_SIGN_APP names
the certificate ("Developer ID Application: ...").
"""
import importlib.metadata
import importlib.util
import os
import re
import site
import subprocess
import sys
import sysconfig
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "leaktrace"


def build(name: str, entry: Path, *options: str) -> None:
    work = ROOT / "build" / name          # one folder each, so that they can be built at the same time
    icon = ROOT / "scripts" / ("icon.icns" if sys.platform == "darwin" else "icon.ico")
    if who := sys.platform == "darwin" and os.environ.get("LEAKTRACE_SIGN_APP"):      # signs the libraries inside the program too
        options += ("--codesign-identity", who, "--osx-entitlements-file", str(ROOT / "scripts/installer/entitlements.plist"))
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--name", name, "--distpath", str(ROOT / "release"),
                    "--workpath", str(work), "--specpath", str(work),
                    "--paths", str(ROOT / "src"), "--icon", str(icon), *options, str(entry)], check=True, env=os.environ | {"PYINSTALLER_CONFIG_DIR": str(work / "cache")})


def licences() -> str:
    """The licence texts of everything that is packed into the programs; most ask to be passed on with it."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    todo = project["dependencies"] + project["optional-dependencies"]["postgres"] + project["optional-dependencies"]["mongodb"] + project["optional-dependencies"]["view"]
    found, out = {}, ["LeakTrace contains the software below. The parts under the LGPL (slh-dsa, psycopg) can be exchanged for other versions\n"
                      "by building the programs again from LeakTrace's source with scripts/build_apps.py."]
    while todo:
        name, extra = re.match(r"([\w.-]+)(?:\[(\w+)\])?", todo.pop()).groups()
        if name.lower() in found:
            continue
        try:
            d = found[name.lower()] = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:       # not needed on this system
            continue
        todo += [r for r in d.requires or [] if "extra ==" not in r or (extra and re.search(rf"extra == .{extra}\b", r))]
    texts = {f"{d.name} {d.version}": [d.locate_file(f).read_text(encoding="utf-8", errors="replace") for f in d.files or []
                                       if re.search(r"licen[cs]e|copying|notice", f.as_posix(), re.I) and f.suffix not in (".py", ".pyc", ".pyi")] for d in found.values()}
    python = [p for d in (sysconfig.get_path("stdlib"), sys.base_prefix) if (p := Path(d) / "LICENSE.txt").is_file()]
    texts["Python " + sys.version.split()[0]] = [p.read_text(encoding="utf-8", errors="replace") for p in python[:1]]
    texts["Fonts, icons and scripts of the console"] = [(SRC / f).read_text(encoding="utf-8") for f in ("web/LICENSES.txt", "three/LICENSE")]
    for name, parts in sorted(texts.items()):
        if not parts:
            sys.exit(f"no licence text found for {name}")
        out += ["=" * 100 + f"\n{name}\n" + "=" * 100, *parts]
    return "\n\n".join(out) + "\n"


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
    # PostgreSQL (Neon), MongoDB and the page viewer are optional for people who run the source; the built server has them
    stores = ["--collect-all", "psycopg", "--collect-all", "psycopg_binary", "--collect-submodules", "pymongo", "--collect-submodules", "dns", "--collect-all", "pypdfium2", "--collect-all", "pypdfium2_raw"]
    todo = [("leaktrace", SRC / "__main__.py", "--onefile", "--console", *hidden, *mypyc, *data, *stores),
            # a macOS app is a folder (LeakTrace-Agent.app); elsewhere it is one file
            ("LeakTrace-Agent", SRC / "device_app.py", "--windowed", "--onedir" if sys.platform == "darwin" else "--onefile", *mypyc,
             # what only the server needs; customtkinter would take PIL along where it is installed
             *[x for m in ("PIL", "pypdfium2", "psycopg", "psycopg_binary", "pymongo", "dns") for x in ("--exclude-module", m)])]
    if sys.platform == "darwin":        # the part that installs updates as root lies outside both apps, where only root can change it
        todo.append(("leaktrace-update", SRC / "update.py", "--onefile", "--console", *mypyc))
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda one: build(*one), todo))
    (ROOT / "release" / "LICENSES.txt").write_text(licences(), encoding="utf-8")
    for f in sorted((ROOT / "release").iterdir()):
        print("built", f)


if __name__ == "__main__":
    main()
