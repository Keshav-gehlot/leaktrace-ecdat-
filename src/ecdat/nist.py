"""NIST's end dates for algorithms, from NIST IR 8547, "Transition to Post-Quantum Cryptography
Standards" (final, October 2026, https://doi.org/10.6028/NIST.IR.8547), read on 22 December 2026.

Only what that report says is here:

* Tables 2 and 4: ECDSA, EdDSA and RSA signatures, finite-field and elliptic-curve
  Diffie-Hellman and RSA key establishment are deprecated after 2030 and disallowed after 2035.
* Section 4.1.3, note 4: SHA-1 is deprecated now and disallowed after 2030; hash functions with
  112-bit collision strength (SHA-224, SHA3-224) are disallowed "in 2030". The report gives no day.
* Tables 3, 5, 6 and 8: ML-DSA, SLH-DSA, ML-KEM, AES, SHA-256 and longer are listed without an end.

An algorithm in neither list is *not in the report*. That is not a statement that it is safe:
MD5, DES and RC4 are missing there because they were never approved or were withdrawn long ago.

These are the dates after which US federal use is no longer allowed. They are no prediction of when
an algorithm is broken, and US federal high-value systems have earlier dates (section 4: 2030 for
key establishment, 2031 for signatures). SP 800-131A is to be revised with detailed schedules.
"""

from __future__ import annotations

SOURCE = "NIST IR 8547 (final, October 2026)"
URL = "https://doi.org/10.6028/NIST.IR.8547"

# algorithm -> (deprecated after this year, disallowed after this year); 0 = deprecated already
_ENDS: dict[str, tuple[int | None, int]] = {
    **dict.fromkeys(("RSA", "ECDSA", "Ed25519", "ECDH", "DH", "ECC P-256", "ECC P-384", "ECC P-521"), (2030, 2035)),
    "SHA-1": (0, 2030),
    **dict.fromkeys(("SHA-224", "SHA3-224"), (None, 2030)),
}
_NO_END = {"AES", "AES-GCM", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256",
           "SHA-3", "ML-DSA", "ML-KEM", "SLH-DSA"}


def transition(algorithm: str) -> dict:
    """{"status": "ends" | "no end date" | "not in the report", and for "ends" the two years}."""
    if algorithm in _ENDS:
        deprecated, disallowed = _ENDS[algorithm]
        return {"status": "ends", "deprecated_after": deprecated, "disallowed_after": disallowed}
    listed = algorithm in _NO_END or algorithm.startswith(("ML-DSA-", "ML-KEM-", "SLH-DSA-"))
    return {"status": "no end date" if listed else "not in the report"}


def words(algorithm: str) -> str:
    t = transition(algorithm)
    if t["status"] != "ends":
        return t["status"]
    first = {0: "deprecated already, ", None: ""}.get(t["deprecated_after"], f"deprecated after {t['deprecated_after']}, ")
    return f"{first}disallowed after {t['disallowed_after']}"


def end_date(algorithm: str) -> str | None:
    """The first day on which it is no longer allowed, as leaktrace's renewal takes it; None without one."""
    t = transition(algorithm)
    return f"{t['disallowed_after'] + 1}-01-01" if t["status"] == "ends" else None
