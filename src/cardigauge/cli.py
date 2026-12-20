"""CardiGauge command-line interface."""

from __future__ import annotations

import html
import json
import sys
from typing import TextIO

from . import __version__
from .model import RULES, Report
from .scan import scan

USAGE = "usage: cardigauge scan <path> [--json|--markdown] [--fail-on high|none] | rules | mcp"


def _quote_go(value: str) -> str:
    return json.dumps(value)


def render(report: Report, markdown: bool = False) -> str:
    title = "## " if markdown else ""
    bullet = "- " if markdown else ""
    parts: list[str] = [
        f"{title}CardiGauge · {report.files} files · {len(report.findings)} high findings\n\n"
    ]
    for f in report.findings:
        file_str = _quote_go(f.file)
        if markdown:
            file_str = "<code>" + html.escape(file_str) + "</code>"
        parts.append(
            f"{bullet}{file_str}:{f.line}:{f.column}  {f.rule} [{f.severity}] "
            f"{f.message}. {f.advice} (synthetic {f.site_multiplier}x)\n"
        )
    e = report.synthetic
    parts.append(
        f"\nSynthetic scenario · {e.sites} risky sites · {e.series} active series · "
        f"mean {e.multiplier:.2f}x · peak {e.max_multiplier}x\n\n"
    )
    parts.append(
        f"Monthly examples in USD · Datadog ${e.datadog:.2f} · Grafana Cloud ${e.grafana:.2f}\n"
    )
    if e.capped:
        parts.append("\nOne or more sites capped at one billion series.\n")
    return "".join(parts)


def run(args: list[str], out: TextIO = sys.stdout) -> tuple[int, str | None]:
    if len(args) == 1:
        arg = args[0]
        if arg == "rules":
            for r in RULES:
                out.write(f"{r.id}  high  {r.title}. {r.advice}\n")
            return 0, None
        if arg == "mcp":
            from .mcp_server import serve

            serve(sys.stdin, out)
            return 0, None
        if arg in ("-h", "--help", "help"):
            out.write(USAGE + "\n")
            return 0, None
        if arg in ("-V", "--version"):
            out.write(f"cardigauge {__version__}\n")
            return 0, None

    if len(args) < 2 or args[0] != "scan":
        return 2, USAGE

    name = ""
    fmt = ""
    fail = "none"
    i = 1
    while i < len(args):
        a = args[i]
        if a in ("--json", "--markdown"):
            if fmt:
                return 2, "choose one output format"
            fmt = a
        elif a == "--fail-on" and i + 1 < len(args):
            i += 1
            fail = args[i]
        elif a.startswith("--fail-on="):
            fail = a.removeprefix("--fail-on=")
        elif not name and not a.startswith("-"):
            name = a
        else:
            return 2, USAGE
        i += 1

    if not name or fail not in ("high", "none"):
        return 2, USAGE

    try:
        report = scan(name, confined=False)
    except (ValueError, OSError) as exc:
        return 2, str(exc)

    if fmt == "--json":
        out.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        out.write(render(report, markdown=(fmt == "--markdown")))

    if fail == "high" and report.findings:
        return 1, None
    return 0, None


def main(argv: list[str] | None = None) -> int:
    code, err = run(sys.argv[1:] if argv is None else argv, sys.stdout)
    if err is not None:
        print(f"cardigauge: {err}", file=sys.stderr)
        code = 2
    return code


if __name__ == "__main__":
    raise SystemExit(main())
