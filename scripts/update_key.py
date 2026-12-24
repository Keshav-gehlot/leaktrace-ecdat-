"""The key that signs LeakTrace's updates: make it once, and use it in the build.

    python scripts/update_key.py new FILE            make the key. FILE's content goes into the secret LEAKTRACE_UPDATE_KEY
                                                     of GitHub's environment "release"; then keep FILE somewhere safe and offline.
                                                     The public half is written to scripts/update.pub: commit that
In .github/workflows/build.yml, with that secret in the environment:
    python scripts/update_key.py android OUT.p12     the key the Android app is signed with (password: leaktrace)
    python scripts/update_key.py sign FOLDER VERSION COMMIT      write FOLDER/update.json over all files in it;
                                                     refused if the key does not belong to scripts/update.pub

Whoever has this key can put a program on every computer that runs LeakTrace. If it is lost, installed
programs accept no further update and have to be installed anew by hand. Nothing here prints the key.
"""
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from leaktrace.pqcore import SLHDSASigner  # noqa: E402
from leaktrace.update import LIST, read, sign  # noqa: E402

NAME, PASSWORD = "LEAKTRACE_UPDATE_KEY", b"leaktrace"
PUBLIC = Path(__file__).resolve().parent / "update.pub"


def new() -> str:
    """One text with both keys: SLH-DSA seeds for the list of files, and the signer of the Android app."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)        # what Android's package signatures offer
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "LeakTrace")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365 * 40)).sign(key, hashes.SHA384()))
    p12 = pkcs12.serialize_key_and_certificates(b"leaktrace", key, cert, None, BestAvailableEncryption(PASSWORD))
    both = {"seeds": [os.urandom(32).hex() for _ in range(3)], "android": base64.b64encode(p12).decode()}
    return base64.b64encode(json.dumps(both).encode()).decode()


def _key(text: str = "") -> dict:
    try:
        return json.loads(base64.b64decode(text or os.environ[NAME], validate=True))
    except (KeyError, ValueError):
        sys.exit(f"{NAME} is missing or was not copied whole")


def _signer(text: str = "") -> SLHDSASigner:
    return SLHDSASigner(seeds=tuple(bytes.fromhex(s) for s in _key(text)["seeds"]))


def public(text: str = "") -> str:
    """The public half of this key, or of the one in the environment."""
    return _signer(text).public_key().hex()


def main(argv: list[str], beside: Path = PUBLIC) -> None:
    """`beside`: where the public half lies."""
    if argv[:1] == ["new"] and len(argv) == 2:
        if beside.exists():
            sys.exit(f"{beside} is there already. Installed programs accept only that key; delete the file yourself if you really want another one.")
        made = new()
        fd = os.open(argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # never over an existing key
        with os.fdopen(fd, "w") as f:
            f.write(made)
        beside.write_text(public(made) + "\n", encoding="ascii")
        print(f"Made {argv[1]}. Copy its whole content into the GitHub secret {NAME}: Settings, Environments, release (not a repository secret).\n"
              f"Then move the file off this computer. Do not commit it and do not send it to anybody. Commit {beside.name}.")
    elif argv[:1] == ["android"] and len(argv) == 2:
        fd = os.open(argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64decode(_key()["android"]))
    elif argv[:1] == ["sign"] and len(argv) == 4:
        folder, signer = Path(argv[1]), _signer()
        if beside.exists() and beside.read_text(encoding="ascii").strip() != signer.public_key().hex():
            sys.exit(f"{NAME} does not belong to {beside.name}: installed programs would refuse this version")
        files = {f.name: {"sha384": hashlib.sha384(f.read_bytes()).hexdigest(), "size": f.stat().st_size} for f in sorted(folder.iterdir())}
        signed = sign(files, argv[2], argv[3], datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), signer)
        read(signed, signer.public_key().hex())         # what the programs will do with it
        (folder / LIST).write_text(json.dumps(signed), encoding="utf-8")
        print(f"signed version {argv[2]}: {', '.join(files)}")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
