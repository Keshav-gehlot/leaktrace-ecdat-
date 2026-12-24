"""Make the installers for the system this runs on, into installers/, from the programs in release/.

    python scripts/build_apps.py && python scripts/build_installers.py [FOLDER]

Windows: LeakTrace-Setup.exe (needs Inno Setup 6). Linux: .deb and .rpm, one for the device app and one
for the server (needs dpkg-deb and rpmbuild). macOS: LeakTrace-<processor>.pkg (pkgbuild and productbuild
come with the system). Without a certificate none is signed by a known publisher, so every system warns before the
first start: docs/SIGNING.md. On a Mac LEAKTRACE_SIGN_APP and LEAKTRACE_SIGN_PKG name the two certificates.
An installer never brings data with it, and removing the program never deletes the server's database and keys.

Next to each program lies a small file that says which version it is and with which key its updates are signed
(scripts/update.pub, made by update_key.py; without that the program never updates itself). On Linux and macOS a service of the
system comes along that installs updates, because the programs belong to root there: src/leaktrace/update.py.
"""
import json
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
RELEASE, OUT = ROOT / "release", Path(sys.argv[1]).absolute() if __name__ == "__main__" and sys.argv[1:] else ROOT / "installers"
# every build gets a higher number, or an update would be taken for the version that is already there
VERSION = re.search(r'^version = "([\d.]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)[1] + "." + os.environ.get("GITHUB_RUN_NUMBER", "0")
LINUX = {   # package: (program in release/, command, name in the menu, needs a terminal, what it is)
    "leaktrace-agent": ("LeakTrace-Agent", "leaktrace-agent", "LeakTrace Agent", False,
                        "Device app of LeakTrace: looks for copies of protected documents after the person agreed"),
    "leaktrace-server": ("leaktrace", "leaktrace", "LeakTrace Server", True, "Server and web console of LeakTrace"),
}


def facts(folder: Path, program: str, package: str) -> None:
    """What update.installed() reads."""
    public = ROOT / "scripts" / "update.pub"
    key = os.environ.get("LEAKTRACE_UPDATE_PUBLIC") or (public.read_text(encoding="ascii") if public.exists() else "")
    me = {"version": VERSION, "commit": os.environ.get("GITHUB_SHA", ""), "package": package, "key": key.strip()}
    if os.environ.get("LEAKTRACE_UPDATE_SOURCE"):       # another place than update.SOURCE, for a fork or a test
        me["source"] = os.environ["LEAKTRACE_UPDATE_SOURCE"]
    (folder / f"{program}.json").write_text(json.dumps(me), encoding="utf-8")


def run(*cmd) -> None:
    subprocess.run([str(c) for c in cmd], check=True)


def windows() -> None:
    iscc = shutil.which("iscc") or r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    told = ROOT / "build" / "facts"         # not into release/: those programs also go out without an installer
    told.mkdir(parents=True, exist_ok=True)
    for program in ("LeakTrace-Agent", "leaktrace"):
        facts(told, program, "LeakTrace-Setup.exe")
    run(iscc, "/Qp", f"/DVersion={VERSION}", f"/DFacts={told}", f"/O{OUT}", ROOT / "scripts" / "installer" / "leaktrace.iss")


def picture() -> bytes:
    """The largest picture in icon.ico; it is a PNG file already."""
    ico = (ROOT / "scripts" / "icon.ico").read_bytes()
    entries = [struct.unpack_from("<4B2H2I", ico, 6 + 16 * i) for i in range(struct.unpack_from("<H", ico, 4)[0])]
    _, size, at = max((e[0] or 256, e[6], e[7]) for e in entries)
    return ico[at:at + size]


UNITS = {
    ".path": """[Unit]
Description=Look for updates that {name} handed over

[Path]
PathExistsGlob=/var/lib/leaktrace/{program}/*.update

[Install]
WantedBy=paths.target
""",
    ".service": """[Unit]
Description=Check the signature of an update of {name} and install it

[Service]
Type=oneshot
ExecStart=/opt/leaktrace/{program} {word}
PrivateTmp=yes
ProtectHome=yes
"""}
# systemd may be missing (containers): then the package works, and updates are installed by hand
AFTER = "if [ -d /run/systemd/system ]; then\n  systemctl daemon-reload || true\n  systemctl enable --now {package}-update.path || true\nfi\n"
BEFORE_REMOVING = "if [ -d /run/systemd/system ]; then systemctl disable --now {package}-update.path || true; fi\n"
AFTER_REMOVING = "if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi\n"


def files(package: str, root: Path, file: str) -> None:
    """What a Linux package puts on the computer. `file`: what this package is called when it is published."""
    program, command, name, terminal, what = LINUX[package]
    for d in ("opt/leaktrace", "usr/bin", "usr/share/applications", "usr/share/icons/hicolor/256x256/apps", "usr/lib/systemd/system", f"var/lib/leaktrace/{program}"):
        (root / d).mkdir(parents=True)
    (root / "var/lib/leaktrace" / program).chmod(0o1733)       # everybody may put an update there, nobody sees those of others
    facts(root / "opt/leaktrace", program, file)
    for end, text in UNITS.items():
        (root / "usr/lib/systemd/system" / f"{package}-update{end}").write_text(
            text.format(name=name, program=program, word="apply-update" if command == "leaktrace" else "--apply-update"), encoding="utf-8")
    shutil.copy(RELEASE / program, root / "opt/leaktrace" / program)
    (root / "opt/leaktrace" / program).chmod(0o755)
    shutil.copy(RELEASE / "LICENSES.txt", root / "opt/leaktrace" / f"LICENSES-{package}.txt")
    (root / "usr/bin" / command).symlink_to(f"/opt/leaktrace/{program}")
    (root / "usr/share/icons/hicolor/256x256/apps" / f"{package}.png").write_bytes(picture())
    (root / "usr/share/applications" / f"{package}.desktop").write_text(
        f"[Desktop Entry]\nType=Application\nName={name}\nComment={what}\nExec=/opt/leaktrace/{program}\nIcon={package}\n"
        f"Terminal={str(terminal).lower()}\nCategories=Utility;Security;\n", encoding="utf-8")


# the app tells about new mail through the desktop's own notifications; without this program it only shows them in its window
NOTIFY = {"leaktrace-agent": ("Recommends: libnotify-bin\n", "Recommends: libnotify\n"), "leaktrace-server": ("", "")}


def linux() -> None:
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    libc = platform.libc_ver()[1]       # the programs need at least the C library they were built with
    for package, (*_, what) in LINUX.items():
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "deb"
            files(package, root, f"{package}_{arch}.deb")
            (root / "DEBIAN").mkdir()
            size = sum(f.stat().st_size for f in root.rglob("*") if f.is_file() and not f.is_symlink()) // 1024
            (root / "DEBIAN/control").write_text(
                f"Package: {package}\nVersion: {VERSION}\nArchitecture: {arch}\nMaintainer: LeakTrace project <noreply@leaktrace.invalid>\n"
                f"Installed-Size: {size}\nDepends: libc6 (>= {libc})\n{NOTIFY[package][0]}Section: utils\nPriority: optional\nDescription: {what}\n", encoding="utf-8")
            for script, text in (("postinst", AFTER), ("prerm", 'if [ "$1" = remove ]; then\n' + BEFORE_REMOVING + "fi\n"), ("postrm", AFTER_REMOVING)):
                (root / "DEBIAN" / script).write_text("#!/bin/sh\nset -e\n" + text.format(package=package), encoding="utf-8")
                (root / "DEBIAN" / script).chmod(0o755)
            run("dpkg-deb", "--root-owner-group", "--build", root, OUT / f"{package}_{arch}.deb")
            stage, spec = Path(d) / "rpm", Path(d) / f"{package}.spec"
            files(package, stage, f"{package}.{platform.machine()}.rpm")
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
{NOTIFY[package][1]}%description
{what}
%install
cp -a {stage}/. %{{buildroot}}/
%post
{AFTER.format(package=package)}
%preun
if [ "$1" = 0 ]; then
{BEFORE_REMOVING.format(package=package)}fi
%postun
{AFTER_REMOVING}
%files
%dir /opt/leaktrace
%dir /var/lib/leaktrace
%dir %attr(1733, root, root) "/var/lib/leaktrace/{LINUX[package][0]}"
{listed}
""", encoding="utf-8")
            run("rpmbuild", "-bb", "--quiet", "--define", f"_topdir {d}/top", "--define", f"_rpmdir {d}/out", "--define", "_rpmfilename %{NAME}.%{ARCH}.rpm", spec)
            for f in (Path(d) / "out").rglob("*.rpm"):
                shutil.copy(f, OUT)


def macos() -> None:
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        agent, server, updates = tmp / "agent", tmp / "server", tmp / "updates"
        arch, ours = platform.machine(), "Library/Application Support/LeakTrace"
        for part, program in ((agent, "LeakTrace-Agent"), (server, "leaktrace")):
            (part / ours).mkdir(parents=True)
            facts(part / ours, program, f"LeakTrace-{arch}.pkg")
        (updates / ours).mkdir(parents=True)
        shutil.copy(RELEASE / "leaktrace-update", updates / ours / "leaktrace-update")
        (updates / ours / "leaktrace-update").chmod(0o755)
        (updates / "Library/LaunchDaemons").mkdir()
        (updates / "Library/LaunchDaemons/org.leaktrace.update.plist").write_bytes(plistlib.dumps({
            "Label": "org.leaktrace.update", "ProgramArguments": [f"/{ours}/leaktrace-update"], "WatchPaths": [f"/{ours}/incoming"], "StartInterval": 86400,
            "StandardOutPath": "/var/log/leaktrace-update.log", "StandardErrorPath": "/var/log/leaktrace-update.log"}))
        (tmp / "scripts").mkdir()
        # an update is installed by this very service: it must not be stopped, or the installation would stop with it
        (tmp / "scripts/postinstall").write_text(f'''#!/bin/sh
mkdir -p "/{ours}/incoming"
chown root:wheel "/{ours}" "/{ours}/incoming"
chmod 755 "/{ours}"
chmod 1733 "/{ours}/incoming"
launchctl print system/org.leaktrace.update >/dev/null 2>&1 || launchctl bootstrap system /Library/LaunchDaemons/org.leaktrace.update.plist || true
exit 0
''')
        (tmp / "scripts/postinstall").chmod(0o755)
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
        if who := os.environ.get("LEAKTRACE_SIGN_APP"):     # the other programs were signed when they were built
            run("codesign", "--force", "--timestamp", "--options", "runtime", "--sign", who, app.parent)
        for name, root in (("agent", agent), ("server", server)):
            plist = tmp / f"{name}.plist"
            run("pkgbuild", "--analyze", "--root", root, plist)
            parts = plistlib.loads(plist.read_bytes())
            for p in parts:         # always into Applications, not wherever an older copy lies; and an older build may replace a newer
                p |= {"BundleIsRelocatable": False, "BundleIsVersionChecked": False}
            plist.write_bytes(plistlib.dumps(parts))
            run("pkgbuild", "--root", root, "--component-plist", plist, "--identifier", f"org.leaktrace.{name}", "--version", VERSION,
                "--install-location", "/", tmp / f"{name}.pkg")
        run("pkgbuild", "--root", updates, "--scripts", tmp / "scripts", "--identifier", "org.leaktrace.update", "--version", VERSION,
            "--install-location", "/", tmp / "updates.pkg")
        (tmp / "all.xml").write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>LeakTrace</title>
  <options customize="always" require-scripts="false" hostArchitectures="{arch}"/>
  <domains enable_localSystem="true"/>
  <choices-outline><line choice="agent"/><line choice="server"/></choices-outline>
  <choice id="agent" title="LeakTrace Agent" description="The device app. It asks for a code and shows the privacy notice; nothing is checked before you agree."><pkg-ref id="org.leaktrace.agent"/><pkg-ref id="org.leaktrace.update"/></choice>
  <choice id="server" title="LeakTrace Server" description="The server with its web console. Only the server computer needs it."><pkg-ref id="org.leaktrace.server"/><pkg-ref id="org.leaktrace.update"/></choice>
  <pkg-ref id="org.leaktrace.agent" version="{VERSION}">agent.pkg</pkg-ref>
  <pkg-ref id="org.leaktrace.server" version="{VERSION}">server.pkg</pkg-ref>
  <pkg-ref id="org.leaktrace.update" version="{VERSION}">updates.pkg</pkg-ref>
</installer-gui-script>
""", encoding="utf-8")
        who = os.environ.get("LEAKTRACE_SIGN_PKG")
        run("productbuild", "--distribution", tmp / "all.xml", "--package-path", tmp, *(("--sign", who, "--timestamp") if who else ()), OUT / f"LeakTrace-{arch}.pkg")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    {"win32": windows, "darwin": macos}.get(sys.platform, linux)()
    for f in sorted(OUT.iterdir()):
        print("built", f, f.stat().st_size)


if __name__ == "__main__":
    main()
