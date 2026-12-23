"""Make the installers for the system this runs on, into installers/, from the programs in release/.

    python scripts/build_apps.py && python scripts/build_installers.py

Windows: LeakTrace-Setup.exe (needs Inno Setup 6). Linux: .deb and .rpm, one for the device app and one
for the server (needs dpkg-deb and rpmbuild). macOS: LeakTrace-<processor>.pkg (pkgbuild and productbuild
come with the system). None is signed by a known publisher, so every system warns before the first start.
An installer never brings data with it, and removing the program never deletes the server's database and keys.
"""
import os
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE, OUT = ROOT / "release", ROOT / "installers"
# every build gets a higher number, or an update would be taken for the version that is already there
VERSION = re.search(r'^version = "([\d.]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)[1] + "." + os.environ.get("GITHUB_RUN_NUMBER", "0")
LINUX = {   # package: (program in release/, command, name in the menu, needs a terminal, what it is)
    "leaktrace-agent": ("LeakTrace-Agent", "leaktrace-agent", "LeakTrace Agent", False,
                        "Device app of LeakTrace: looks for copies of protected documents after the person agreed"),
    "leaktrace-server": ("leaktrace", "leaktrace", "LeakTrace Server", True, "Server and web console of LeakTrace"),
}


def run(*cmd) -> None:
    subprocess.run([str(c) for c in cmd], check=True)


def windows() -> None:
    iscc = shutil.which("iscc") or r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    run(iscc, "/Qp", f"/DVersion={VERSION}", f"/O{OUT}", ROOT / "scripts" / "installer" / "leaktrace.iss")


def picture() -> bytes:
    """The largest picture in icon.ico; it is a PNG file already."""
    ico = (ROOT / "scripts" / "icon.ico").read_bytes()
    entries = [struct.unpack_from("<4B2H2I", ico, 6 + 16 * i) for i in range(struct.unpack_from("<H", ico, 4)[0])]
    _, size, at = max((e[0] or 256, e[6], e[7]) for e in entries)
    return ico[at:at + size]


def files(package: str, root: Path) -> None:
    """What a Linux package puts on the computer."""
    program, command, name, terminal, what = LINUX[package]
    for d in ("opt/leaktrace", "usr/bin", "usr/share/applications", "usr/share/icons/hicolor/256x256/apps"):
        (root / d).mkdir(parents=True)
    shutil.copy(RELEASE / program, root / "opt/leaktrace" / program)
    (root / "opt/leaktrace" / program).chmod(0o755)
    shutil.copy(RELEASE / "LICENSES.txt", root / "opt/leaktrace" / f"LICENSES-{package}.txt")
    (root / "usr/bin" / command).symlink_to(f"/opt/leaktrace/{program}")
    (root / "usr/share/icons/hicolor/256x256/apps" / f"{package}.png").write_bytes(picture())
    (root / "usr/share/applications" / f"{package}.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName={name}\nComment={what}\nExec=/opt/leaktrace/{program}\nIcon={package}\n"
        f"Terminal={str(terminal).lower()}\nCategories=Utility;Security;\n", encoding="utf-8")


def linux() -> None:
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    libc = platform.libc_ver()[1]       # the programs need at least the C library they were built with
    for package, (*_, what) in LINUX.items():
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "deb"
            files(package, root)
            (root / "DEBIAN").mkdir()
            size = sum(f.stat().st_size for f in root.rglob("*") if f.is_file() and not f.is_symlink()) // 1024
            (root / "DEBIAN/control").write_text(
                f"Package: {package}\nVersion: {VERSION}\nArchitecture: {arch}\nMaintainer: LeakTrace project <noreply@leaktrace.invalid>\n"
                f"Installed-Size: {size}\nDepends: libc6 (>= {libc})\nSection: utils\nPriority: optional\nDescription: {what}\n", encoding="utf-8")
            run("dpkg-deb", "--root-owner-group", "--build", root, OUT / f"{package}_{arch}.deb")
            stage, spec = Path(d) / "rpm", Path(d) / f"{package}.spec"
            files(package, stage)
            listed = "\n".join(f'"/{f.relative_to(stage)}"' for f in sorted(stage.rglob("*")) if f.is_symlink() or f.is_file())
            # the programs carry their own payload behind the machine code: stripping or rewriting them would cut it off
            spec.write_text(f"""%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
%global _build_id_links none
Name: {package}
Version: {VERSION}
Release: 1
Summary: {what.split(":")[0]}
License: see /opt/leaktrace/LICENSES-{package}.txt
AutoReqProv: no
Requires: glibc >= {libc}
%description
{what}
%install
cp -a {stage}/. %{{buildroot}}/
%files
{listed}
""", encoding="utf-8")
            run("rpmbuild", "-bb", "--quiet", "--define", f"_topdir {d}/top", "--define", f"_rpmdir {d}/out", "--define", "_rpmfilename %{NAME}.%{ARCH}.rpm", spec)
            for f in (Path(d) / "out").rglob("*.rpm"):
                shutil.copy(f, OUT)


def macos() -> None:
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        agent, server = tmp / "agent", tmp / "server"
        (agent / "Applications").mkdir(parents=True)
        shutil.copytree(RELEASE / "LeakTrace-Agent.app", agent / "Applications/LeakTrace-Agent.app", symlinks=True)
        # the server prints its token and is stopped with Ctrl+C, so its icon opens it in Terminal
        app = server / "Applications/LeakTrace Server.app/Contents"
        (app / "MacOS").mkdir(parents=True)
        (app / "Resources").mkdir()
        (server / "usr/local/bin").mkdir(parents=True)
        shutil.copy(RELEASE / "leaktrace", server / "usr/local/bin/leaktrace")
        shutil.copy(ROOT / "scripts/icon.icns", app / "Resources/icon.icns")
        shutil.copy(RELEASE / "LICENSES.txt", app / "Resources")
        # not into the agent's bundle: a file added after PyInstaller signed it would break its signature
        (agent / "usr/local/share/leaktrace").mkdir(parents=True)
        shutil.copy(RELEASE / "LICENSES.txt", agent / "usr/local/share/leaktrace")
        (app / "MacOS/open-server").write_text("#!/bin/sh\nexec /usr/bin/open -a Terminal /usr/local/bin/leaktrace\n")
        (app / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": "org.leaktrace.server", "CFBundleName": "LeakTrace Server", "CFBundleExecutable": "open-server",
            "CFBundleIconFile": "icon", "CFBundlePackageType": "APPL", "CFBundleShortVersionString": VERSION, "CFBundleVersion": VERSION}))
        for f in (app / "MacOS/open-server", server / "usr/local/bin/leaktrace"):
            f.chmod(0o755)
        for name, root in (("agent", agent), ("server", server)):
            plist = tmp / f"{name}.plist"
            run("pkgbuild", "--analyze", "--root", root, plist)
            parts = plistlib.loads(plist.read_bytes())
            for p in parts:         # always into Applications, not wherever an older copy lies; and an older build may replace a newer
                p |= {"BundleIsRelocatable": False, "BundleIsVersionChecked": False}
            plist.write_bytes(plistlib.dumps(parts))
            run("pkgbuild", "--root", root, "--component-plist", plist, "--identifier", f"org.leaktrace.{name}", "--version", VERSION,
                "--install-location", "/", tmp / f"{name}.pkg")
        arch = platform.machine()
        (tmp / "all.xml").write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>LeakTrace</title>
  <options customize="always" require-scripts="false" hostArchitectures="{arch}"/>
  <domains enable_localSystem="true"/>
  <choices-outline><line choice="agent"/><line choice="server"/></choices-outline>
  <choice id="agent" title="LeakTrace Agent" description="The device app. It asks for a code and shows the privacy notice; nothing is checked before you agree."><pkg-ref id="org.leaktrace.agent"/></choice>
  <choice id="server" title="LeakTrace Server" description="The server with its web console. Only the server computer needs it."><pkg-ref id="org.leaktrace.server"/></choice>
  <pkg-ref id="org.leaktrace.agent" version="{VERSION}">agent.pkg</pkg-ref>
  <pkg-ref id="org.leaktrace.server" version="{VERSION}">server.pkg</pkg-ref>
</installer-gui-script>
""", encoding="utf-8")
        run("productbuild", "--distribution", tmp / "all.xml", "--package-path", tmp, OUT / f"LeakTrace-{arch}.pkg")


def main() -> None:
    OUT.mkdir(exist_ok=True)
    {"win32": windows, "darwin": macos}.get(sys.platform, linux)()
    for f in sorted(OUT.iterdir()):
        print("built", f, f.stat().st_size)


if __name__ == "__main__":
    main()
