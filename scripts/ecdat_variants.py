"""Does ECDAT still see a call when somebody writes it in another way?

    python scripts/ecdat_variants.py [--write]

Every case is a small input file whose algorithm is known, because the file is made from it: one of a few ordinary calls, written in many ways
that mean the same. Detectors are known to lose calls like this (Ami et al., IEEE S&P 2022). Nothing in ECDAT is changed for the test.
Each way is tried with several calls. "Not resolved" means that ECDAT points at the call and says that it cannot name the algorithm.
The decoys hold the same words where nothing is called; there, any answer is a false alarm.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from ecdat.scan import scan_source  # noqa: E402

OUT = ROOT / "docs" / "paper" / "generated"

# --- Python: (module, function, arguments, algorithm) ---
PY = [("hashlib", "md5", "data", "MD5"), ("hashlib", "sha1", "data", "SHA-1"), ("cryptography.hazmat.primitives.asymmetric.rsa", "generate_private_key", "65537, 2048", "RSA"),
      ("cryptography.hazmat.primitives.ciphers.aead", "AESGCM", "key", "AES-GCM"), ("Crypto.Cipher.DES", "new", "key, 1", "DES")]
PY_WAYS = {
    "plainly": lambda m, f, a: f"{_imp(m)}x = {m.rpartition('.')[2]}.{f}({a})\n",
    "module under another name": lambda m, f, a: f"import {m} as q\nx = q.{f}({a})\n",
    "function imported under another name": lambda m, f, a: f"from {m} import {f} as q\nx = q({a})\n",
    "import inside the function": lambda m, f, a: f"def go(data, key):\n    from {m} import {f}\n    return {f}({a})\n",
    "over several lines, with a comment": lambda m, f, a: f"import {m} as q\nx = q.{f}(  # old\n    {a}\n)\n",
    "space before the bracket": lambda m, f, a: f"import {m} as q\nx = q.{f} ({a})\n",
    "function kept in a variable": lambda m, f, a: f"{_imp(m)}make = {m.rpartition('.')[2]}.{f}\nx = make({a})\n",
    "function looked up by its name": lambda m, f, a: f"{_imp(m)}x = getattr({m.rpartition('.')[2]}, '{f}')({a})\n",
    "module imported by its name": lambda m, f, a: f"import importlib\nx = importlib.import_module('{m}').{f}({a})\n",
    "function in a table": lambda m, f, a: f"{_imp(m)}T = {{'old': {m.rpartition('.')[2]}.{f}}}\nx = T['old']({a})\n",
}
# --- names of algorithms in strings: (call with {} for the name, name, algorithm) ---
PY_NAMED = [("import hashlib\nx = hashlib.new({})\n", "md5", "MD5"), ("import hashlib\nx = hashlib.new({}, data)\n", "sha1", "SHA-1"), ("import hashlib\nx = hashlib.new({})\n", "sha256", "SHA-256")]
PY_NAMES = {
    "name as it is": lambda n: ("", f"'{n}'"), "name in capital letters": lambda n: ("", f"'{n.upper()}'"), "name in a constant": lambda n: (f"ALG = '{n}'\n", "ALG"),
    "name put together with +": lambda n: ("", f"'{n[:2]}' + '{n[2:]}'"), "name put together from two constants": lambda n: (f"A = '{n[:2]}'\nB = '{n[2:]}'\n", "A + B"),
    "name given with its keyword": lambda n: ("", f"name='{n}'"), "name changed by a string function": lambda n: ("", f"'{n.upper()}'.lower()"),
    "name in a formatted string": lambda n: (f"N = '{n[2:]}'\n", f"f'{n[:2]}{{N}}'"), "only its beginning is fixed": lambda n: ("", f"'{n[:2]}' + data"),
}
JAVA = [("MessageDigest.getInstance({})", "MD5", "MD5"), ("Cipher.getInstance({})", "DES/CBC/PKCS5Padding", "DES"), ("KeyPairGenerator.getInstance({})", "RSA", "RSA"),
        ("Cipher.getInstance({})", "AES/GCM/NoPadding", "AES-GCM"), ("Mac.getInstance({})", "HmacSHA1", "SHA-1")]
JAVA_NAMES = {
    "name as it is": lambda n: ("", f'"{n}"'), "name in small letters": lambda n: ("", f'"{n.lower()}"'), "name in a constant": lambda n: (f'static final String ALG = "{n}";', "ALG"),
    "constant of another class in the file": lambda n: (f'static class Names {{ static final String ALG = "{n}"; }}', "Names.ALG"),
    "name put together with +": lambda n: ("", f'"{n[:2]}" + "{n[2:]}"'), "name over two lines with +": lambda n: ("", f'"{n[:2]}"\n            + "{n[2:]}"'),
    "name put together from two constants": lambda n: (f'static final String A = "{n[:2]}"; static final String B = "{n[2:]}";', "A + B"),
    "with a provider": lambda n: ("", f'"{n}", "BC"'), "comment before the name": lambda n: ("", f'/* legacy */ "{n}"'), "name on the next line": lambda n: ("", f'\n            "{n}"'),
    "name changed by a string function": lambda n: ("", f'"{n.lower()}".toUpperCase()'), "name given to the method": lambda n: ("", "alg"),
    "only its beginning is fixed": lambda n: ("", f'"{n[:2]}" + alg'),
}
C_NAMED = [("EVP_get_digestbyname({})", "MD5", "MD5"), ("EVP_get_digestbyname({})", "SHA1", "SHA-1"), ("EVP_get_digestbyname({})", "SHA256", "SHA-256")]
C_NAMES = {"name as it is": lambda n: ("", f'"{n}"'), "name in a macro": lambda n: (f'#define ALG "{n}"', "ALG"), "name in a constant": lambda n: (f'static const char *ALG = "{n}";', "ALG"),
           "name in an array constant": lambda n: (f'static const char ALG[] = "{n}";', "ALG"), "name in two strings side by side": lambda n: ("", f'"{n[:2]}" "{n[2:]}"')}
C = [("EVP_md5", "", "MD5"), ("EVP_sha1", "", "SHA-1"), ("RSA_generate_key_ex", "rsa, 2048, e, 0", "RSA"), ("EVP_aes_256_gcm", "", "AES-GCM"), ("DSA_generate_key", "dsa", "DSA")]
C_WAYS = {
    "plainly": lambda f, a: ("", f"{f}({a})"), "space before the bracket": lambda f, a: ("", f"{f} ({a})"), "bracket on the next line": lambda f, a: ("", f"{f}\n        ({a})"),
    "arguments over two lines": lambda f, a: ("", f"{f}(\n        {a})"), "function in brackets": lambda f, a: ("", f"({f})({a})"),
    "function behind a macro": lambda f, a: (f"#define MAKE {f}", f"MAKE({a})"), "call behind a macro": lambda f, a: (f"#define MAKE() {f}({a})", "MAKE()"),
}
GO = [("crypto/md5", "New", "", "MD5"), ("crypto/sha1", "Sum", "data", "SHA-1"), ("crypto/rsa", "GenerateKey", "rand.Reader, 2048", "RSA"), ("crypto/des", "NewCipher", "key", "DES"),
      ("crypto/ecdsa", "GenerateKey", "curve, rand.Reader", "ECDSA")]
GO_WAYS = {
    "plainly": lambda m, f, a: (f'"{m}"', f"{m.rpartition('/')[2]}.{f}({a})"), "package under another name": lambda m, f, a: (f'q "{m}"', f"q.{f}({a})"),
    "package names left out (dot import)": lambda m, f, a: (f'. "{m}"', f"{f}({a})"), "arguments over two lines": lambda m, f, a: (f'"{m}"', f"{m.rpartition('/')[2]}.{f}(\n\t\t{a})"),
    "function kept in a variable": lambda m, f, a: (f'"{m}"', f"func() any {{ make := {m.rpartition('/')[2]}.{f}; return make({a}) }}()"),
}


def _imp(module: str) -> str:
    package, _, name = module.rpartition(".")
    return f"from {package} import {name}\n" if package else f"import {name}\n"


def java(before: str, call: str) -> str:
    return f"import java.security.*;\nclass A {{\n    {before}\n    Object go(String alg) throws Exception {{\n        return {call};\n    }}\n}}\n"


def c(before: str, call: str) -> str:
    return f"#include <openssl/evp.h>\n{before}\nvoid go(void) {{\n    use({call});\n}}\n"


def go(package: str, call: str) -> str:
    return f'package a\n\nimport (\n\t"crypto/rand"\n\t{package}\n)\n\nfunc run() {{\n\tuse({call})\n}}\n'


def cases():
    """(language, way, file name, source, algorithm)"""
    for way, w in PY_WAYS.items():
        for m, f, a, alg in PY:
            yield "Python", way, "a.py", w(m, f, a), alg
    for way, w in PY_NAMES.items():
        for call, n, alg in PY_NAMED:
            before, name = w(n)
            yield "Python", way, "a.py", before + call.format(name), alg
    for way, w in JAVA_NAMES.items():
        for call, n, alg in JAVA:
            before, name = w(n)
            yield "Java", way, "A.java", java(before, call.format(name)), alg
    for way, w in C_WAYS.items():
        for f, a, alg in C:
            yield "C", way, "a.c", c(*w(f, a)), alg
    for way, w in C_NAMES.items():
        for call, n, alg in C_NAMED:
            before, name = w(n)
            yield "C", way, "a.c", c(before, call.format(name)), alg
    for way, w in GO_WAYS.items():
        for m, f, a, alg in GO:
            yield "Go", way, "a.go", go(*w(m, f, a)), alg


DECOYS = [
    ("a.py", '"""Once used hashlib.md5(x)."""\nx = 1  # hashlib.md5(x)\n'), ("a.py", "def md5(x):\n    return x\ny = md5(1)\n"), ("a.py", "class rsa:\n    pass\nx = rsa()\n"),
    ("a.py", "name = 'md' + '5'\nprint(name)\n"), ("a.py", "import shapes as hashlib_\nx = getattr(hashlib_, 'area')(2)\n"), ("a.py", "from colours import new as md5\nx = md5('red')\n"),
    ("A.java", java("", '"MD" + "5"')), ("A.java", java('static final String ALG = "MD5";', "ALG.length()")), ("A.java", java("", 'Registry.find("M" + "D5")')),
    ("A.java", java("// MessageDigest.getInstance(\"MD5\")", "null")), ("a.c", c('#define ALG "MD5"', "strlen (ALG)")), ("a.c", c("/* EVP_md5 () */", "0")), ("a.c", c("", '"call EVP_md5 () here"')),
    ("a.go", go('q "example.org/paint"', "q.New()")), ("a.go", go('md5 "example.org/paint"', "md5.New()")), ("a.go", go('. "example.org/paint"', "New()")), ("a.go", go('"strings"', "strings.Count(`call md5.New() here\nHash: SHA256\n\n(signed)`, `x`)")),
]


def judge(name: str, source: str, algorithm: str) -> tuple[str, set[str]]:
    """(found, not resolved or missed; what else was reported)"""
    got = {f.algorithm for f in scan_source(source, name)}
    return ("found" if algorithm in got else "not resolved" if "UNRESOLVED" in got else "missed"), got - {algorithm, "UNRESOLVED"}


def main() -> int:
    table: dict[tuple[str, str], list[str]] = {}
    extra = []
    for language, way, name, source, algorithm in cases():
        answer, more = judge(name, source, algorithm)
        table.setdefault((language, way), []).append(answer)
        extra += [(language, way, algorithm, m) for m in sorted(more)]
    alarms = [(name, source, sorted({f.algorithm for f in scan_source(source, name)})) for name, source in DECOYS if scan_source(source, name)]
    count = lambda answers, what: sum(a == what for a in answers)
    lines = [f"| {language} | {way} | {len(a)} | {count(a, 'found')} | {count(a, 'not resolved')} | {count(a, 'missed')} |" for (language, way), a in table.items()]
    everything = [a for answers in table.values() for a in answers]
    text = "\n".join(["| Language | The call is written | Files | Found | Not resolved | Missed |", "|---|---|---|---|---|---|", *lines,
                      f"| **All** | | **{len(everything)}** | **{count(everything, 'found')}** | **{count(everything, 'not resolved')}** | **{count(everything, 'missed')}** |",
                      "", f"Other algorithms reported beside the right one: {len(extra)}. Decoys with a false alarm: {len(alarms)} of {len(DECOYS)}."]) + "\n"
    print(text, *extra, *alarms, sep="\n")
    if "--write" in sys.argv:
        (OUT / "ecdat_variants.md").write_text("# The same calls, written in many ways\n\nGenerated by `scripts/ecdat_variants.py --write`. Made-up files, a regression set and no accuracy result: "
                                               "the ways were chosen here, and ECDAT was improved with them in view.\n\n" + text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
