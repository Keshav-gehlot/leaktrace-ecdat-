"""Scan a folder, one file or a container image for cryptographic algorithm use.

Source files are matched here; compiled programs, Java and Android archives, keys and certificates
go to binary.py, and container images to image.py.

Matching is on the whole file, so a call broken over several lines is one match, reported at
its first line. Names are resolved within one file only: Python imports and aliases, and in
every language a string constant that the file assigns exactly once. An algorithm that arrives
from another file, a configuration value or a parameter is reported as UNRESOLVED.

Comments are blanked before matching (and, for Python, docstrings), so a sentence such
as "we no longer use MD5" in a comment is not reported. String literals in code are kept,
because Java and others name algorithms in strings (``Cipher.getInstance("AES/GCM/...")``).
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings
from dataclasses import dataclass
from pathlib import Path

from .binary import MAX_BYTES as MAX_BINARY, TooLarge, scan_bytes
from .rules import BY_NAME, RULES, Rule

C_LIKE = {".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".go", ".js", ".ts", ".kt", ".rs"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist"}
MAX_BYTES = 2_000_000   # ponytail: skip very large (likely generated) files


@dataclass(frozen=True)
class Finding:
    path: str      # relative to the scanned root, with forward slashes
    line: int      # 1-based; 0 in a compiled file
    rule: Rule
    how: str = "source"        # or calls, contains, certificate, key (binary.py)
    detail: str = ""           # what gave it away in a compiled file
    offset: int | None = None  # and where, if at one place

    @property
    def algorithm(self) -> str:
        return self.rule.algorithm


def _blank_python(src: str) -> list[str]:
    lines = src.splitlines()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                (r, c), _ = tok.start, tok.end
                lines[r - 1] = lines[r - 1][:c]
        for node in ast.walk(ast.parse(src)):
            body = getattr(node, "body", None)
            if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                    and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                for i in range(body[0].lineno - 1, body[0].end_lineno):
                    lines[i] = ""
    except (SyntaxError, tokenize.TokenError):
        pass   # unparsable file: fall back to raw lines rather than skip it
    return lines


# a quotation mark can be a character by itself, '"', and starts no string then
_C_COMMENT = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\[^\n]|[^'\\\n])\'''', re.S)
_JS_COMMENT = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*\'''', re.S)       # '...' is a string there


def _blank_c_like(src: str, script: bool = False) -> list[str]:
    def keep_strings(m: re.Match) -> str:
        s = m.group(0)          # an algorithm's name in a string counts, a call written in one does not
        return s.replace("(", " ") if s[0] in "\"'" else re.sub(r"[^\n]", " ", s)
    return (_JS_COMMENT if script else _C_COMMENT).sub(keep_strings, src).splitlines()


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _own_nodes(scope: ast.AST) -> list[ast.AST]:
    """The nodes of one scope, without the insides of functions defined in it."""
    out, todo = [], list(ast.iter_child_nodes(scope))
    while todo:
        node = todo.pop()
        out.append(node)
        if not isinstance(node, _SCOPES):
            todo.extend(ast.iter_child_nodes(node))
    return out


def _names_in(nodes: list[ast.AST], outer: dict[str, ast.expr]) -> dict[str, ast.expr]:
    """What each name stands for in this scope: an import, or a string assigned exactly once.
    A name bound here in any other way hides the outer meaning."""
    imports, constants, bound = {}, {}, {}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                local = a.asname or a.name.split(".")[0]
                full = a.name if a.asname else local
                if isinstance(node, ast.ImportFrom):
                    full = f"{node.module}.{a.name}" if node.module else a.name
                imports[local] = ast.Name(full)   # unparses as the dotted name
            continue
        name = (node.id if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
                else node.arg if isinstance(node, ast.arg)
                else node.name if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else None)
        if name:
            bound[name] = bound.get(name, 0) + 1
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            constants[node.targets[0].id] = node.value
    return ({k: v for k, v in outer.items() if k not in bound}
            | {k: v for k, v in imports.items() if k not in bound}
            | {k: v for k, v in constants.items() if bound[k] == 1 and k not in imports})


def _resolved_python_calls(src: str) -> list[tuple[int, str, int]]:
    """(line, call text, length of the callee) for every call, with imports and once-assigned
    string constants written out: ``from hashlib import md5 as m; m(x)`` -> ``hashlib.md5(x)``.
    A function passed on without being called (``hmac.new(k, m, hashlib.md5)``) is written as
    a bare ``hashlib.md5(``; scan_file matches those against the hash rules only."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return []   # unparsable: the plain text match still runs
    out, todo = [], [(tree, {})]
    while todo:
        scope, outer = todo.pop()
        nodes = _own_nodes(scope)
        names = _names_in(nodes, outer)

        class Resolve(ast.NodeTransformer):
            def visit_Name(self, node, names=names):
                return names.get(node.id, node) if isinstance(node.ctx, ast.Load) else node

        callees = {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        for node in nodes:
            if isinstance(node, _SCOPES):
                todo.append((node, names))
            passed = (isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load)
                      and id(node) not in callees)
            if isinstance(node, ast.Call) or passed:
                done = Resolve().visit(ast.parse(ast.unparse(node), mode="eval").body)
                text = ast.unparse(done)
                out.append((node.lineno, text + "(" if passed else text,
                            len(text if passed else ast.unparse(done.func))))
    return out


_CONSTANT = re.compile(r'\b([A-Za-z_]\w*)\s*(?::?=)\s*("(?:\\.|[^"\\\n])*")\s*[;\n]')
_ASSIGNED = re.compile(r"\b([A-Za-z_]\w*)\s*[+:]?=(?!=)")
_NAMED_ARG = re.compile(r"(\b(?:getInstance|EVP_get_digestbyname|EVP_get_cipherbyname)\(\s*)([A-Za-z_]\w*)(?=\s*[,)])")


def _resolve_constants(text: str) -> str:
    """Write out a string constant used as the algorithm name, if the file assigns it once.
    Keeps line breaks, so line numbers stay right."""
    values = dict(_CONSTANT.findall(text))
    times: dict[str, int] = {}
    for name in _ASSIGNED.findall(text):
        times[name] = times.get(name, 0) + 1
    return _NAMED_ARG.sub(lambda m: m.group(1) + (values[m.group(2)] if times.get(m.group(2)) == 1
                                                  and m.group(2) in values else m.group(2)), text)


def is_source(name: str) -> bool:
    return Path(name).suffix in C_LIKE | {".py"}


def scan_source(src: str, rel: str) -> list[Finding]:
    with warnings.catch_warnings():       # what the parser thinks of somebody else's code
        warnings.simplefilter("ignore")
        return _scan_source(src, rel)


def _scan_source(src: str, rel: str) -> list[Finding]:
    found: dict[tuple[int, str], Finding] = {}

    def add(line: int, rule: Rule) -> None:
        found.setdefault((line, rule.algorithm), Finding(rel, line, rule))

    python = rel.endswith(".py")
    text = "\n".join(_blank_python(src)) if python else _resolve_constants("\n".join(_blank_c_like(src, rel.endswith((".js", ".ts")))))
    calls = _resolved_python_calls(src) if python else []
    for rule in RULES:
        if not (python and calls and rule.algorithm == "UNRESOLVED"):   # judged on the resolved call
            for m in rule.pattern.finditer(text):
                add(text.count("\n", 0, m.start()) + 1, rule)
        for line, call, callee in calls:
            m = rule.pattern.search(call)
            if m and m.start() < callee and (rule.primitive == "hash" or not call.endswith("(")):
                add(line, rule)   # the call itself, not one nested in its arguments
    return [found[k] for k in sorted(found)]


def scan_content(data: bytes, rel: str) -> list[Finding]:
    """One file, source or compiled. Raises ``binary.TooLarge``."""
    if is_source(rel):
        if len(data) > MAX_BYTES:
            raise TooLarge(rel)
        return scan_source(data.decode("utf-8", "replace").replace("\r\n", "\n"), rel)
    return [Finding(rel + ("!" + inner if inner else ""), 0, BY_NAME[hit.algorithm], hit.how, hit.detail, hit.offset) for inner, hit in scan_bytes(data, rel)]


def scan(root: str | Path, skipped: list[str] | None = None) -> list[Finding]:
    """Every file under ``root``, or the one file it names. Files too large to read are added to
    ``skipped``, so that the caller can say what was left out."""
    root = Path(root)
    out: list[Finding] = []
    for p in [root] if root.is_file() else sorted(root.rglob("*")):
        rel = p.name if p == root else p.relative_to(root).as_posix()
        if p.is_symlink() or not p.is_file() or SKIP_DIRS.intersection(rel.split("/")):
            continue
        try:
            if p.stat().st_size > MAX_BINARY:
                raise TooLarge(rel)
            out.extend(scan_content(p.read_bytes(), rel))
        except TooLarge:
            if skipped is not None:
                skipped.append(rel)
    return out
