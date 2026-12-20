"""PromQL and YAML alert/recording-rule cardinality analyzer."""

from __future__ import annotations

import re

from .model import Site, Source, risky

_EXPR_KEY = re.compile(r"^(\s*(?:-\s*)?expr\s*:\s*)")
_GROUP = re.compile(r"\bby\s*\(([^()]*)\)", re.IGNORECASE)
_ALL = re.compile(r'=~\s*(?:"\.\*"|\'\.\*\'|`\.\*`)')


def prom_syntax(text: str) -> str:
    """Preserve offsets for diagnostics while hiding comments and quoted content.

    The exact regex-all literal (".*", '.*', `.*`) remains visible to the check.
    """
    chars = list(text)
    n = len(chars)
    i = 0
    while i < n:
        q = chars[i]
        if q == "#":
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        if q not in ('"', "'", "`"):
            i += 1
            continue
        start = i
        i += 1
        while i < n and chars[i] != q:
            if chars[i] == "\\" and q != "`" and i + 1 < n:
                i += 1
            i += 1
        if i < n:
            i += 1
        if i - start == 4 and text[start + 1 : start + 3] == ".*":
            continue
        for j in range(start, i):
            if chars[j] != "\n":
                chars[j] = " "
    return "".join(chars)


def scan_prom(src: Source, code: str, is_yaml: bool) -> None:
    if not is_yaml:
        _scan_query(src, code, 1, 1)
        return

    lines = code.split("\n")
    i = 0
    while i < len(lines):
        m = _EXPR_KEY.match(lines[i])
        if not m:
            i += 1
            continue
        prefix = m.group(1)
        indent = len(lines[i]) - len(lines[i].lstrip(" \t"))
        if prefix.strip().startswith("-"):
            indent += 2
        value = lines[i][len(prefix) :].strip()
        j = i + 1
        while j < len(lines):
            stripped = lines[j].strip()
            if stripped and not stripped.startswith("#"):
                line_indent = len(lines[j]) - len(lines[j].lstrip(" \t"))
                if line_indent <= indent:
                    break
            j += 1

        text = value
        if j > i + 1:
            text += "\n" + "\n".join(lines[i + 1 : j])
        text = text.strip()
        if len(text) > 1 and text[0] in ("'", '"') and text[0] == text[-1]:
            if "\n" not in text:
                prefix += " "
            text = text[1:-1].replace('\\"', '"')
        _scan_query(src, text, i + 1, len(prefix) + 1)
        i = j


def _scan_query(src: Source, text: str, line: int, col: int) -> None:
    masked = prom_syntax(text)
    msg = ""
    pos = -1

    all_match = _ALL.search(masked)
    if all_match is not None:
        pos = all_match.start()
        msg = "Regex matches every value"

    found_group = False
    for m in _GROUP.finditer(masked):
        for label in m.group(1).split(","):
            k = label.strip()
            if not risky(k):
                continue
            if pos < 0 or m.start() < pos:
                pos = m.start()
            if msg:
                msg += ". "
            msg += "Grouping by " + k
            found_group = True
            break
        if found_group:
            break

    if pos >= 0:
        last_nl = masked.rfind("\n", 0, pos)
        if last_nl >= 0:
            col = pos - last_nl
        else:
            col += pos
        src.check(Site(line=line + masked.count("\n", 0, pos), col=col, query=msg))
