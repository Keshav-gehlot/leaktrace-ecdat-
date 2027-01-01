"""Scan a folder, one file or a container image for cryptographic algorithm use.

Source files are matched here; compiled programs, Java and Android archives, keys and certificates
go to binary.py, and container images to image.py.

Matching is on the whole file, so a call broken over several lines is one match, reported at
its first line. Names are resolved within one file only: imports under another name (Python, Go), a
function kept under another name, and in every language a string constant that the file assigns exactly
once, also if the name of the algorithm is put together from several. An algorithm that arrives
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
    except (SyntaxError, ValueError, RecursionError, MemoryError, tokenize.TokenError):
        pass   # unparsable file: fall back to raw lines rather than skip it
    return lines


# a quotation mark can be a character by itself, '"', and starts no string then
_C_COMMENT = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\[^\n]|[^'\\\n])\'''', re.S)
_JS_COMMENT = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*\'''', re.S)       # '...' is a string there

_GO_COMMENT = re.compile(_C_COMMENT.pattern + "|`[^`]*`", re.S)


def _blank_c_like(src: str, rel: str) -> list[str]:
    go = rel.endswith(".go")
    pattern = _JS_COMMENT if rel.endswith((".js", ".ts")) else _GO_COMMENT if go else _C_COMMENT

    def keep_strings(m: re.Match) -> str:
        s = m.group(0)          # an algorithm's name in a string counts, a call written in one does not
        if s[0] not in "\"'`":
            return re.sub(r"[^\n]", " ", s)
        return re.sub(r"[(.]" if go else r"\(", " ", s)       # Go's md5.New is a use without a bracket too
    return pattern.sub(keep_strings, src).splitlines()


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


def _dotted(node: ast.AST | None, names: dict[str, ast.expr]) -> str:
    """``r.generate_private_key`` with the import behind ``r`` written out; "" if it is anything else."""
    rest = ""
    while isinstance(node, ast.Attribute):
        node, rest = node.value, f".{node.attr}{rest}"
    known = names.get(node.id) if isinstance(node, ast.Name) else None
    return ast.unparse(known) + rest if isinstance(known, (ast.Name, ast.Attribute)) else ""


def _names_in(nodes: list[ast.AST], outer: dict[str, ast.expr]) -> dict[str, ast.expr]:
    """What each name stands for in this scope: an import, or a string or an imported function assigned exactly once.
    A name bound here in any other way hides the outer meaning."""
    imports, constants, bound, kept = {}, {}, {}, {}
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
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                constants[node.targets[0].id] = node.value
            else:
                kept[node.targets[0].id] = node.value
    known = {k: v for k, v in (outer | imports).items() if k not in bound}
    for name, value in kept.items():               # make = rsa.generate_private_key
        if function := _dotted(value, known):
            constants[name] = ast.Name(function, ast.Load())
    return known | {k: v for k, v in constants.items() if bound[k] == 1 and k not in imports}


class _Resolve(ast.NodeTransformer):
    """Writes out names, and what can be read off without running anything: 'md' + '5', f'md{FIVE}', getattr(hashlib, 'md5')."""

    def __init__(self, names: dict[str, ast.expr]) -> None:
        self.names = names

    def visit_Name(self, node):
        return self.names.get(node.id, node) if isinstance(node.ctx, ast.Load) else node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        a, b = node.left, node.right
        if isinstance(node.op, ast.Add) and isinstance(a, ast.Constant) and isinstance(b, ast.Constant) and isinstance(a.value, str) and isinstance(b.value, str):
            return ast.Constant(a.value + b.value)
        return node

    def visit_JoinedStr(self, node):
        self.generic_visit(node)
        parts = [p.value if isinstance(p, ast.FormattedValue) and p.conversion == -1 and p.format_spec is None else p for p in node.values]
        if all(isinstance(p, ast.Constant) and isinstance(p.value, str) for p in parts):
            return ast.Constant("".join(p.value for p in parts))
        return node

    def visit_Call(self, node):
        self.generic_visit(node)
        last = node.args[-1].value if node.args and isinstance(node.args[-1], ast.Constant) else None
        if isinstance(last, str) and not node.keywords:
            called = ast.unparse(node.func)
            if called == "getattr" and len(node.args) == 2 and last.isidentifier():
                return ast.Attribute(node.args[0], last, ast.Load())
            if called in ("importlib.import_module", "__import__") and len(node.args) == 1 and all(p.isidentifier() for p in last.split(".")):
                return ast.Name(last, ast.Load())
        return node


def _resolved_python_calls(src: str) -> list[tuple[int, str, int]]:
    """(line, call text, length of the callee) for every call, with imports and once-assigned
    string constants written out: ``from hashlib import md5 as m; m(x)`` -> ``hashlib.md5(x)``.
    A function passed on without being called (``hmac.new(k, m, hashlib.md5)``) is written as
    a bare ``hashlib.md5(``; scan_file matches those against the hash rules only."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []   # unparsable: the plain text match still runs
    out, todo = [], [(tree, {})]
    while todo:
        scope, outer = todo.pop()
        nodes = _own_nodes(scope)
        names = _names_in(nodes, outer)
        callees = {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        for node in nodes:
            if isinstance(node, _SCOPES):
                todo.append((node, names))
            passed = (isinstance(node, (ast.Attribute, ast.Name)) and isinstance(node.ctx, ast.Load)
                      and id(node) not in callees)
            if isinstance(node, ast.Call) or passed:
                try:
                    done = _Resolve(names).visit(ast.parse(ast.unparse(node), mode="eval").body)
                    text = ast.unparse(done)
                    passed = not isinstance(done, ast.Call)        # also getattr(hashlib, "md5") by itself
                    out.append((node.lineno, text + "(" if passed else text,
                                len(text if passed else ast.unparse(done.func))))
                except RecursionError:          # a thousand strings joined with +: the function counts, what it is given stays open
                    if function := _dotted(getattr(node, "func", None), names):
                        out.append((node.lineno, function + "(_)", len(function)))
    return out


_STRING = r'"(?:\\.|[^"\\\n])*"'
_BRACKET, _GO_BRACKET = re.compile(r"(?<=\w)(\s+)\("), re.compile(r"(?<=\w)([ \t]+)\(")      # in Go a line ends the statement
_CONSTANT = re.compile(rf"\b([A-Za-z_]\w*)\s*(?:\[\w*\]\s*)?:?=\s*({_STRING})\s*[;\n]|^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+({_STRING})[ \t]*$", re.M)
_KEPT = re.compile(r"\b([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_][\w.]*)\s*[;\n]|^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+([A-Za-z_]\w*)[ \t]*$", re.M)
_ASSIGNED = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[\w*\]\s*)?[+:]?=(?!=)|^[ \t]*#[ \t]*define[ \t]+(\w+)", re.M)
_PART = rf"(?:{_STRING}|[A-Za-z_][\w.]*)"
_NAMED_ARG = re.compile(rf"(\b(?:getInstance|EVP_get_digestbyname|EVP_get_cipherbyname)\(\s*)({_PART}(?:(?:\s*\+\s*|(?<=\")\s+(?=\")){_PART})*)(?=\s*[,)])")
_GO_IMPORTS = re.compile(r'^import\s*(?:\(([^()]*)\)|([^\n(]*))', re.M)
_GO_RENAMED = re.compile(r'(?:^|[\n;])\s*([A-Za-z]\w*)\s+"([^"\n]+)"')


def _resolve_names(text: str, go: bool) -> str:
    """Write calls the way the rules expect them. Keeps line breaks, so line numbers stay right.
    - ``EVP_md5 ()`` becomes ``EVP_md5( )``, and a Go package gets its own name back: ``import h "crypto/md5"``, ``h.New()``;
    - a function that the file keeps under another name exactly once is written out where it is called;
    - so is a string constant used as the algorithm's name, alone or put together with others."""
    text = (_GO_BRACKET if go else _BRACKET).sub(r"(\1", text)
    if go:
        renamed = {a: re.sub(r"/v\d+$", "", path).rpartition("/")[2] for block in _GO_IMPORTS.findall(text) for a, path in _GO_RENAMED.findall("\n" + "".join(block))}
        if renamed:
            text = re.sub(rf"(?<![\w.\"/])({'|'.join(map(re.escape, renamed))})\.(?=\w)", lambda m: renamed[m[1]] + ".", text)
    times: dict[str, int] = {}
    for pair in _ASSIGNED.findall(text):
        times["".join(pair)] = times.get("".join(pair), 0) + 1
    values = {a or c: b or d for a, b, c, d in _CONSTANT.findall(text) if times.get(a or c) == 1}
    kept = {a or c: b or d for a, b, c, d in _KEPT.findall(text) if times.get(a or c) == 1}
    if kept:
        text = re.sub(r"(?<![\w.])([A-Za-z_]\w*)\(", lambda m: kept.get(m[1], m[1]) + "(", text)

    classes = {"", "this", *re.findall(r"\b(?:class|interface|enum|record)\s+(\w+)", text)}

    def named(m: re.Match) -> str:
        parts = []
        for part in re.findall(_PART, m[2]):
            owner, _, name = part.rpartition(".")
            if part[0] != '"' and owner.rpartition(".")[2] in classes:
                part = values.get(name, part)
            if part[0] != '"':
                return m[0]
            parts.append(part[1:-1])
        return m[1] + '"' + "".join(parts) + '"' + "\n" * m[2].count("\n")
    return _NAMED_ARG.sub(named, text)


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
    text = "\n".join(_blank_python(src)) if python else _resolve_names("\n".join(_blank_c_like(src, rel)), rel.endswith(".go"))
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
