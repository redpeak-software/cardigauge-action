"""File, directory, and snippet scanner with strict local confinement."""

from __future__ import annotations

import os
from pathlib import Path

from .golang import scan_go
from .model import Report, Source
from .prom import scan_prom
from .script import scan_script

MAX_FILE = 4 << 20
_SKIP_DIRS = frozenset({".git", ".build", "node_modules", "vendor", ".venv", "__pycache__"})

_LANG_MAP = {
    "go": "go",
    "golang": "go",
    "py": "py",
    "python": "py",
    "ts": "js",
    "tsx": "js",
    "js": "js",
    "jsx": "js",
    "mjs": "js",
    "cjs": "js",
    "typescript": "js",
    "javascript": "js",
    "yaml": "yaml",
    "yml": "yaml",
    "promql": "promql",
    "prom": "promql",
    "rules": "promql",
}


def language(name: str) -> str:
    return _LANG_MAP.get(name.lower().lstrip("."), "")


def _scan_code(report: Report, filename: str, kind: str, code: str, is_snippet: bool) -> None:
    report.files += 1
    src = Source(report, filename)
    if kind == "go":
        scan_go(src, code, is_snippet)
    elif kind in ("yaml", "promql"):
        scan_prom(src, code, kind == "yaml")
    else:
        scan_script(src, code, kind == "py")


def snippet(lang: str, code: str) -> Report:
    report = Report()
    kind = language(lang)
    if not kind or len(code.encode("utf-8")) > MAX_FILE:
        raise ValueError("unsupported language or snippet over 4 MiB")
    _scan_code(report, "snippet." + kind, kind, code, True)
    return report


def _check_no_symlink_components(base: Path, rel: Path) -> None:
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("expected a supported regular file or directory")


def scan(name: str, confined: bool = False) -> Report:
    report = Report()
    if not name:
        raise ValueError("missing path")

    if confined:
        p = Path(name)
        if p.is_absolute():
            raise ValueError("use a path within the working directory")
        cwd = Path.cwd().resolve()
        norm = Path(os.path.normpath(name))
        if norm.is_absolute() or (norm.parts and norm.parts[0] == ".."):
            raise ValueError("use a path within the working directory")
        _check_no_symlink_components(cwd, norm)
        target = cwd / norm
        if not target.exists():
            raise FileNotFoundError(f"open {name}: no such file or directory")
        resolved = target.resolve()
        if resolved != cwd and cwd not in resolved.parents:
            raise ValueError("use a path within the working directory")
        display_root = "." if str(norm) == "." else norm.as_posix()
    else:
        raw_p = Path(name)
        if raw_p.is_symlink():
            raise ValueError("expected a supported regular file or directory")
        if not raw_p.exists():
            raise FileNotFoundError(f"open {name}: no such file or directory")
        target = raw_p
        clean = os.path.normpath(name)
        display_root = "." if clean == "." else Path(clean).name

    if target.is_file():
        if target.is_symlink():
            raise ValueError("expected a supported regular file or directory")
        kind = language(target.suffix)
        if not kind:
            raise ValueError("expected a supported regular file or directory")
        _scan_file(report, target, display_root, kind)
    elif target.is_dir():
        _walk_dir(report, target, display_root, confined)
    else:
        raise ValueError("expected a supported regular file or directory")

    if report.files == 0:
        raise ValueError("no supported files found")
    return report


def _walk_dir(report: Report, root: Path, display_root: str, confined: bool) -> None:
    def _onerror(err: OSError) -> None:
        raise err

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_onerror):
        cur_dir = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not (cur_dir / d).is_symlink()
        )
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            kind = language(fpath.suffix)
            if not kind:
                continue
            rel = fpath.relative_to(root).as_posix()
            display = rel if display_root == "." else f"{display_root}/{rel}"
            _scan_file(report, fpath, display, kind)


def _scan_file(report: Report, fpath: Path, display_name: str, kind: str) -> None:
    with fpath.open("rb") as fh:
        data = fh.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{display_name} exceeds 4 MiB")
    code = data.decode("utf-8", errors="replace")
    _scan_code(report, display_name, kind, code, False)
