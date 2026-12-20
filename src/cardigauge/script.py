"""Balanced-token scanner for Python, JavaScript, and TypeScript instrumentation."""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Site, Source, raw_path, stats_owner

_RAW_TEMPLATE_PATHS = (
    "req.url",
    "request.path",
    "req.path",
    "request.url",
    "request.url.path",
    "req.originalUrl",
)

_METRIC_CTORS = frozenset(
    {
        "Counter",
        "Gauge",
        "Histogram",
        "Summary",
        "Info",
        "Enum",
        "createCounter",
        "createHistogram",
        "createUpDownCounter",
        "createGauge",
        "create_counter",
        "create_histogram",
        "create_up_down_counter",
        "create_gauge",
    }
)

_STATSD_METHODS = frozenset(
    {
        "increment",
        "decrement",
        "distribution",
        "gauge",
        "timing",
        "histogram",
        "count",
        "set",
        "incr",
        "decr",
    }
)


@dataclass
class Tok:
    text: str
    line: int
    col: int
    quoted: bool = False
    template: bool = False
    inner: list[Tok] = field(default_factory=list)

    def is_op(self, val: str) -> bool:
        return not self.quoted and self.text == val


def _is_word(ch: str) -> bool:
    o = ord(ch)
    return (
        ch in ("_", "$")
        or (65 <= o <= 90)
        or (97 <= o <= 122)
        or (48 <= o <= 57)
        or o >= 128
    )


class _Lexer:
    def __init__(self, src: str, py: bool) -> None:
        self.src = src
        self.n = len(src)
        self.pos = 0
        self.line = 1
        self.col = 1
        self.tokens = 0
        self.py = py

    def step(self) -> None:
        if self.src[self.pos] == "\n":
            self.line += 1
            self.col = 1
        else:
            self.col += 1
        self.pos += 1

    def skip(self, count: int) -> None:
        for _ in range(count):
            self.step()

    def read(self, depth: int) -> list[Tok]:
        if depth > 256:
            raise ValueError("nesting limit exceeded")
        out: list[Tok] = []
        src = self.src
        n = self.n
        while self.pos < n:
            b = src[self.pos]
            if ord(b) <= 32:
                self.step()
                continue
            if (self.py and b == "#") or (not self.py and src.startswith("//", self.pos)):
                while self.pos < n and src[self.pos] != "\n":
                    self.step()
                continue
            if not self.py and src.startswith("/*", self.pos):
                self.skip(2)
                while self.pos < n and not src.startswith("*/", self.pos):
                    self.step()
                if self.pos < n:
                    self.skip(2)
                continue

            self.tokens += 1
            if self.tokens > (1 << 18):
                raise ValueError("token limit exceeded")

            tok = Tok(text=b, line=self.line, col=self.col)
            start = self.pos
            self.step()
            if b in (")", "]", "}"):
                if depth > 0:
                    return out
            elif b in ("(", "[", "{"):
                tok.inner = self.read(depth + 1)
            elif b in ('"', "'", "`"):
                delim = b
                if self.py and src.startswith(b * 3, start):
                    delim = b * 3
                    self.skip(2)
                str_start = self.pos
                while self.pos < n and not src.startswith(delim, self.pos):
                    if src[self.pos] == "\\" and self.pos + 1 < n:
                        self.step()
                    self.step()
                tok.quoted = True
                tok.text = src[str_start : self.pos]
                if self.pos < n:
                    self.skip(len(delim))
                tok.template = b == "`" and "${" in tok.text
                if self.py and out and out[-1].text.lower() == "f" and not out[-1].quoted:
                    tok.template = "{" in tok.text
                    out.pop()
            elif _is_word(b):
                while self.pos < n and _is_word(src[self.pos]):
                    self.step()
                tok.text = src[start : self.pos]
            out.append(tok)
        return out


def _split(ts: list[Tok]) -> list[list[Tok]]:
    out: list[list[Tok]] = []
    i = 0
    n = len(ts)
    while i < n:
        j = i
        while j < n and not ts[j].is_op(","):
            j += 1
        if j > i:
            out.append(ts[i:j])
        i = j + 1
    return out


def _field(ts: list[Tok]) -> tuple[str, list[Tok]]:
    if len(ts) >= 3 and (ts[1].is_op(":") or ts[1].is_op("=")):
        return ts[0].text, ts[2:]
    return "", ts


def _script_raw(ts: list[Tok]) -> bool:
    n = len(ts)
    for i, t in enumerate(ts):
        if t.template:
            for p in _RAW_TEMPLATE_PATHS:
                if "{" + p + "}" in t.text:
                    return True
        if i + 2 < n and not t.quoted and ts[i + 1].is_op("."):
            prefix = t.text + "." + ts[i + 2].text
            if raw_path(prefix) or (
                i + 4 < n and ts[i + 3].is_op(".") and raw_path(prefix + "." + ts[i + 4].text)
            ):
                return True
        if t.inner and _script_raw(t.inner):
            return True
    return False


def _interpolated(ts: list[Tok]) -> bool:
    n = len(ts)
    for i, t in enumerate(ts):
        if t.is_op("+") and (i == 0 or i + 1 == n or not ts[i - 1].quoted or not ts[i + 1].quoted):
            return True
        if t.template or t.is_op("%") or t.is_op("format") or t.is_op("("):
            return True
    return False


def _script_labels(x: Site, ts: list[Tok], values: bool) -> None:
    if not ts:
        return
    if ts[0].is_op("[") or ts[0].is_op("{") or ts[0].is_op("("):
        ts = ts[0].inner
    for part in _split(ts):
        k, v = _field(part)
        if k == "tags" and v and (v[0].is_op("[") or v[0].is_op("{")):
            _script_labels(x, v, False)
            continue
        if k == "" and not values:
            k = part[0].text.split(":", 1)[0]
        x.labels.append(k)
        if _script_raw(v):
            x.raw = True


def _option(x: Site, k: str, v: list[Tok]) -> None:
    if not v:
        return
    if k == "name":
        x.dynamic = _interpolated(v)
    elif k in ("labels", "labelnames", "labelNames", "tags", "attributes"):
        _script_labels(x, v, False)
    elif k in ("buckets", "boundaries"):
        if v[0].is_op("[") or v[0].is_op("("):
            x.buckets = len(_split(v[0].inner))
        if (
            len(v) > 1
            and v[1].is_op("(")
            and (v[0].is_op("linearBuckets") or v[0].is_op("exponentialBuckets"))
        ):
            args = _split(v[1].inner)
            if len(args) == 3:
                try:
                    x.buckets = int(args[2][0].text, 10)
                except ValueError:
                    pass


def scan_script(src: Source, code: str, py: bool) -> None:
    try:
        tokens = _Lexer(code, py).read(0)
    except ValueError as exc:
        raise ValueError(f"{src.file}: {exc}") from exc
    _calls(src, tokens, py)


def _calls(src: Source, ts: list[Tok], py: bool) -> None:
    for i, t in enumerate(ts):
        if t.quoted or not t.inner:
            continue
        _calls(src, t.inner, py)
        if i == 0 or not t.is_op("(") or ts[i - 1].quoted:
            continue

        fn_idx = i - 1
        fn = ts[fn_idx]
        # prom-client accepts a string literal union as its label type.
        if not py and fn.is_op(">"):
            j = i - 2
            while j > 0 and i - j < 256:
                if ts[j].is_op("<"):
                    fn_idx = j - 1
                    fn = ts[fn_idx]
                    break
                if not ts[j].quoted and not ts[j].is_op("|"):
                    break
                j -= 1

        owner = ""
        if fn_idx >= 2 and ts[fn_idx - 1].is_op("."):
            owner = ts[fn_idx - 2].text

        x = Site(line=fn.line, col=fn.col)
        args = _split(t.inner)
        if not args:
            continue

        name = fn.text
        if name in _METRIC_CTORS:
            if py and name == "Counter" and (owner == "collections" or len(args) == 1):
                continue
            x.histogram = "histogram" in name.lower()
            for j, a in enumerate(args):
                k, v = _field(a)
                if k != "":
                    _option(x, k, v)
                elif j == 0 and v[0].is_op("{"):
                    for o in _split(v[0].inner):
                        ok, ov = _field(o)
                        _option(x, ok, ov)
                elif j == 0:
                    x.dynamic = _interpolated(v)
                elif j == 2 and (v[0].is_op("[") or v[0].is_op("(")):
                    _script_labels(x, v, False)
        elif name in ("labels", "label"):
            if owner == "":
                continue
            if args[0][0].is_op("{"):
                _script_labels(x, args[0], False)
            else:
                _script_labels(x, t.inner, True)
        elif name in ("String", "string"):
            if owner != "attribute" or len(args) < 2:
                continue
            x.labels = [args[0][0].text]
            x.raw = _script_raw(args[1])
        elif name in _STATSD_METHODS:
            if name == "set" and owner != "" and args[0][0].is_op("{") and len(args) > 1:
                _script_labels(x, args[0], False)
            else:
                if not stats_owner(owner):
                    continue
                x.dynamic = _interpolated(args[0])
                for j, a in enumerate(args):
                    k, v = _field(a)
                    if k == "tags" or (j > 0 and k == "" and (v[0].is_op("[") or v[0].is_op("{"))):
                        _script_labels(x, v, False)
        elif name in ("add", "record", "inc", "dec", "observe"):
            if owner == "":
                continue
            for j, a in enumerate(args):
                # OTel add/record take a measurement first. Set.add takes just an item.
                if j == 0 and name in ("add", "record"):
                    continue
                k, v = _field(a)
                if k in ("attributes", "labels") or (k == "" and v[0].is_op("{")):
                    _script_labels(x, v, False)
        else:
            continue

        src.check(x)
