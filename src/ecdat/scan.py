"""Scan a source tree for cryptographic algorithm use.

Comments are blanked before matching (and, for Python, docstrings), so a sentence such
as "we no longer use MD5" in a comment is not reported. String literals in code are kept,
because Java and others name algorithms in strings (``Cipher.getInstance("AES/GCM/...")``).
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path

from .rules import RULES, Rule

C_LIKE = {".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".go", ".js", ".ts", ".kt", ".rs"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist"}
MAX_BYTES = 2_000_000   # ponytail: skip very large (likely generated) files


@dataclass(frozen=True)
class Finding:
    path: str      # relative to the scanned root, with forward slashes
    line: int      # 1-based
    rule: Rule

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


_C_COMMENT = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"', re.S)


def _blank_c_like(src: str) -> list[str]:
    def keep_strings(m: re.Match) -> str:
        s = m.group(0)
        return s if s.startswith('"') else re.sub(r"[^\n]", " ", s)
    return _C_COMMENT.sub(keep_strings, src).splitlines()


def scan_file(path: Path, root: Path) -> list[Finding]:
    if path.stat().st_size > MAX_BYTES:
        return []
    src = path.read_text(encoding="utf-8", errors="replace")
    lines = _blank_python(src) if path.suffix == ".py" else _blank_c_like(src)
    rel = path.relative_to(root).as_posix()
    return [Finding(rel, n, rule) for n, text in enumerate(lines, 1)
            for rule in RULES if rule.pattern.search(text)]


def scan(root: str | Path) -> list[Finding]:
    root = Path(root)
    out: list[Finding] = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and not SKIP_DIRS.intersection(p.relative_to(root).parts) \
                and (p.suffix == ".py" or p.suffix in C_LIKE):
            out.extend(scan_file(p, root))
    return out
