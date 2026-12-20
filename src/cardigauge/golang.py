"""Static Go instrumentation analyzer (Prometheus, OpenTelemetry, Datadog)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Site, Source, raw_path, stats_owner

MAX_EXPANDED_BUDGET = 4 * (4 << 20)

_PROM_CTORS = frozenset(
    {
        "NewCounterVec",
        "NewGaugeVec",
        "NewHistogramVec",
        "NewSummaryVec",
        "NewCounter",
        "NewGauge",
        "NewHistogram",
        "NewSummary",
    }
)
_ATTR_FUNCS = frozenset({"String", "StringSlice", "Int", "Int64", "Float64", "Bool"})
_LABEL_FUNCS = frozenset({"WithLabelValues", "CurryWith", "With", "Labels"})
_STATSD_FUNCS = frozenset(
    {
        "Count",
        "Incr",
        "Decr",
        "Histogram",
        "Timing",
        "Distribution",
        "Gauge",
        "Set",
        "TimeInMilliseconds",
    }
)
_OTEL_INSTR_FUNCS = frozenset(
    {
        "Int64Counter",
        "Float64Counter",
        "Float64Histogram",
        "Int64Histogram",
        "Int64Gauge",
        "Float64Gauge",
    }
)
_BUCKET_FUNCS = frozenset({"LinearBuckets", "ExponentialBuckets", "ExponentialBucketsRange"})


@dataclass
class _GoTok:
    text: str
    line: int
    col: int
    kind: str  # "ident", "string", "number", "op", "group"
    inner: list[_GoTok] = field(default_factory=list)

    def is_op(self, val: str) -> bool:
        return self.kind in ("op", "group") and self.text == val

    def is_ident(self, val: str | None = None) -> bool:
        if self.kind != "ident":
            return False
        return val is None or self.text == val


def _is_go_ident_start(ch: str) -> bool:
    return ch == "_" or ch.isalpha()


def _is_go_ident_part(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


class _GoLexer:
    def __init__(self, src: str, filename: str) -> None:
        self.src = src
        self.filename = filename
        self.n = len(src)
        self.pos = 0
        self.line = 1
        self.col = 1
        self.tokens = 0

    def _err(self, line: int) -> ValueError:
        return ValueError(f"invalid Go in {self.filename} near line {line}")

    def step(self) -> None:
        if self.src[self.pos] == "\n":
            self.line += 1
            self.col = 1
        else:
            self.col += 1
        self.pos += 1

    def read(self, closer: str = "", depth: int = 0) -> list[_GoTok]:
        if depth > 256:
            raise ValueError(f"{self.filename}: nesting limit exceeded")
        out: list[_GoTok] = []
        src = self.src
        n = self.n
        while self.pos < n:
            b = src[self.pos]
            if b in (" ", "\t", "\r", "\n"):
                self.step()
                continue
            if src.startswith("//", self.pos):
                while self.pos < n and src[self.pos] != "\n":
                    self.step()
                continue
            if src.startswith("/*", self.pos):
                start_line = self.line
                self.step()
                self.step()
                closed = False
                while self.pos < n:
                    if src.startswith("*/", self.pos):
                        self.step()
                        self.step()
                        closed = True
                        break
                    self.step()
                if not closed:
                    raise self._err(start_line)
                continue

            self.tokens += 1
            if self.tokens > (1 << 18):
                raise ValueError(f"{self.filename}: token limit exceeded")

            line, col = self.line, self.col
            if b in (")", "]", "}"):
                if b == closer:
                    self.step()
                    return out
                raise self._err(line)

            if b in ("(", "[", "{"):
                match = {"(": ")", "[": "]", "{": "}"}[b]
                self.step()
                inner = self.read(match, depth + 1)
                out.append(_GoTok(text=b, line=line, col=col, kind="group", inner=inner))
                continue

            if b == '"':
                start_line = line
                self.step()
                buf: list[str] = []
                closed = False
                while self.pos < n:
                    ch = src[self.pos]
                    if ch == "\n":
                        raise self._err(start_line)
                    if ch == "\\":
                        self.step()
                        if self.pos >= n:
                            raise self._err(start_line)
                        esc = src[self.pos]
                        buf.append(
                            {
                                "n": "\n",
                                "t": "\t",
                                "r": "\r",
                                '"': '"',
                                "\\": "\\",
                            }.get(esc, esc)
                        )
                        self.step()
                        continue
                    if ch == '"':
                        self.step()
                        closed = True
                        break
                    buf.append(ch)
                    self.step()
                if not closed:
                    raise self._err(start_line)
                out.append(_GoTok(text="".join(buf), line=line, col=col, kind="string"))
                continue

            if b == "`":
                start_line = line
                self.step()
                start = self.pos
                closed = False
                while self.pos < n:
                    if src[self.pos] == "`":
                        raw = src[start : self.pos]
                        self.step()
                        closed = True
                        break
                    self.step()
                if not closed:
                    raise self._err(start_line)
                out.append(_GoTok(text=raw, line=line, col=col, kind="string"))
                continue

            if b == "'":
                start_line = line
                self.step()
                closed = False
                while self.pos < n:
                    if src[self.pos] == "\\":
                        self.step()
                        if self.pos < n:
                            self.step()
                        continue
                    if src[self.pos] == "'":
                        self.step()
                        closed = True
                        break
                    if src[self.pos] == "\n":
                        raise self._err(start_line)
                    self.step()
                if not closed:
                    raise self._err(start_line)
                out.append(_GoTok(text="'", line=line, col=col, kind="number"))
                continue

            if _is_go_ident_start(b):
                start = self.pos
                while self.pos < n and _is_go_ident_part(src[self.pos]):
                    self.step()
                out.append(_GoTok(text=src[start : self.pos], line=line, col=col, kind="ident"))
                continue

            if b.isdigit() or (b == "." and self.pos + 1 < n and src[self.pos + 1].isdigit()):
                start = self.pos
                while self.pos < n and (
                    src[self.pos].isalnum() or src[self.pos] in (".", "_")
                ):
                    self.step()
                out.append(_GoTok(text=src[start : self.pos], line=line, col=col, kind="number"))
                continue

            if b == ":" and self.pos + 1 < n and src[self.pos + 1] == "=":
                self.step()
                self.step()
                out.append(_GoTok(text=":=", line=line, col=col, kind="op"))
                continue

            self.step()
            out.append(_GoTok(text=b, line=line, col=col, kind="op"))

        if closer:
            raise self._err(self.line)
        return out


def _split_commas(ts: list[_GoTok]) -> list[list[_GoTok]]:
    out: list[list[_GoTok]] = []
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


def _split_kv(ts: list[_GoTok]) -> tuple[list[_GoTok] | None, list[_GoTok]]:
    for idx, tok in enumerate(ts):
        if tok.is_op(":"):
            return ts[:idx], ts[idx + 1 :]
    return None, ts


def _selector_chain(ts: list[_GoTok]) -> str:
    if not ts:
        return ""
    if ts[0].kind != "ident":
        return ""
    parts = [ts[0].text]
    i = 1
    while i + 1 < len(ts) and ts[i].is_op(".") and ts[i + 1].kind == "ident":
        parts.append(ts[i + 1].text)
        i += 2
    if i != len(ts):
        return ""
    return ".".join(parts)


def _extract_imports(ts: list[_GoTok]) -> set[str]:
    aliases = {"attribute"}
    i = 0
    n = len(ts)
    while i < n:
        if ts[i].is_ident("import") and i + 1 < n:
            nxt = ts[i + 1]
            if nxt.is_op("("):
                inner = nxt.inner
                j = 0
                while j < len(inner):
                    if inner[j].kind == "ident" and j + 1 < len(inner) and inner[j + 1].kind == "string":
                        if inner[j + 1].text.endswith("/attribute"):
                            aliases.add(inner[j].text)
                        j += 2
                    else:
                        j += 1
                i += 2
                continue
            if nxt.kind == "ident" and i + 2 < n and ts[i + 2].kind == "string":
                if ts[i + 2].text.endswith("/attribute"):
                    aliases.add(nxt.text)
                i += 3
                continue
        i += 1
    return aliases


def _collect_bindings(ts: list[_GoTok], env: dict[str, list[_GoTok]]) -> None:
    """Collect single-identifier same-file var/const/:= initializers."""
    n = len(ts)
    i = 0
    while i < n:
        t = ts[i]
        if t.kind == "group" and t.inner:
            _collect_bindings(t.inner, env)

        # name := expr
        if t.kind == "ident" and i + 1 < n and ts[i + 1].is_op(":="):
            name = t.text
            rhs_start = i + 2
            rhs_end = _expr_end(ts, rhs_start)
            if rhs_end > rhs_start:
                env[name] = ts[rhs_start:rhs_end]
            i = rhs_end
            continue

        # var/const name [type] = expr
        if t.is_ident("var") or t.is_ident("const"):
            if i + 1 < n and ts[i + 1].is_op("("):
                _collect_var_block(ts[i + 1].inner, env)
                i += 2
                continue
            if i + 1 < n and ts[i + 1].kind == "ident":
                name = ts[i + 1].text
                j = i + 2
                while j < n and not ts[j].is_op("=") and not ts[j].is_op(";"):
                    if ts[j].line != ts[i + 1].line and ts[j].kind == "ident":
                        break
                    j += 1
                if j < n and ts[j].is_op("="):
                    rhs_start = j + 1
                    rhs_end = _expr_end(ts, rhs_start)
                    if rhs_end > rhs_start:
                        env[name] = ts[rhs_start:rhs_end]
                    i = rhs_end
                    continue
        i += 1


def _collect_var_block(ts: list[_GoTok], env: dict[str, list[_GoTok]]) -> None:
    n = len(ts)
    i = 0
    while i < n:
        if ts[i].kind == "ident":
            name = ts[i].text
            j = i + 1
            while j < n and not ts[j].is_op("=") and ts[j].line == ts[i].line:
                j += 1
            if j < n and ts[j].is_op("="):
                rhs_start = j + 1
                rhs_end = _expr_end(ts, rhs_start)
                if rhs_end > rhs_start:
                    env[name] = ts[rhs_start:rhs_end]
                i = rhs_end
                continue
        i += 1


def _expr_end(ts: list[_GoTok], start: int) -> int:
    n = len(ts)
    if start >= n:
        return start
    i = start
    while i < n:
        tok = ts[i]
        if tok.is_op(";"):
            return i
        if i > start:
            prev = ts[i - 1]
            if tok.line > prev.line and prev.text not in ("+", "-", "*", "/", ",", ".", ":=", "="):
                return i
            if tok.is_ident("func") or tok.is_ident("var") or tok.is_ident("const") or tok.is_ident("type"):
                if not prev.is_op("="):
                    return i
        i += 1
    return i


class _GoAnalyzer:
    def __init__(self, src: Source, aliases: set[str], env: dict[str, list[_GoTok]]) -> None:
        self.src = src
        self.aliases = aliases
        self.env = env
        self.budget = MAX_EXPANDED_BUDGET

    def resolve(self, expr: list[_GoTok]) -> list[_GoTok]:
        cur = expr
        for _ in range(8):
            if len(cur) == 1 and cur[0].kind == "ident":
                nxt = self.env.get(cur[0].text)
                if nxt is None:
                    break
                cur = nxt
            else:
                break
        return cur

    def literal(self, expr: list[_GoTok]) -> str:
        res = self.resolve(expr)
        if len(res) == 1 and res[0].kind == "string":
            return res[0].text
        return ""

    def dynamic_name(self, expr: list[_GoTok]) -> bool:
        res = self.resolve(expr)
        if not res:
            return False
        if len(res) == 1 and res[0].kind == "string":
            return False
        for i, tok in enumerate(res):
            if tok.is_op("+"):
                left = res[:i]
                right = res[i + 1 :]
                return self.literal(left) == "" or self.literal(right) == ""
        for i in range(1, len(res)):
            if res[i].is_op("(") and res[i - 1].kind == "ident":
                return True
        return False

    def go_raw(self, expr: list[_GoTok]) -> bool:
        res = self.resolve(expr)
        return self._scan_raw(res)

    def _scan_raw(self, ts: list[_GoTok]) -> bool:
        n = len(ts)
        for i, t in enumerate(ts):
            if t.kind == "ident" and i + 2 < n and ts[i + 1].is_op(".") and ts[i + 2].kind == "ident":
                parts = [t.text, ts[i + 2].text]
                k = i + 3
                if raw_path(".".join(parts)):
                    return True
                while k + 1 < n and ts[k].is_op(".") and ts[k + 1].kind == "ident":
                    parts.append(ts[k + 1].text)
                    if raw_path(".".join(parts)):
                        return True
                    k += 2
            if t.inner and self._scan_raw(t.inner):
                return True
        return False

    def _is_composite_lit(self, expr: list[_GoTok]) -> tuple[list[_GoTok] | None, list[_GoTok] | None]:
        """Return (type_tokens, brace_inner) if expr is a Go composite literal."""
        res = self.resolve(expr)
        if len(res) >= 2 and res[-1].is_op("{"):
            return res[:-1], res[-1].inner
        return None, None

    def _is_slice_type(self, type_toks: list[_GoTok]) -> bool:
        return bool(type_toks) and type_toks[0].is_op("[")

    def bucket_count(self, expr: list[_GoTok]) -> int:
        res = self.resolve(expr)
        type_toks, brace = self._is_composite_lit(res)
        if brace is not None and type_toks is not None:
            return len(_split_commas(brace))
        if len(res) >= 2 and res[-1].is_op("("):
            fn_name, _owner, _pos = self._call_target(res, len(res) - 1)
            if fn_name in _BUCKET_FUNCS:
                args = _split_commas(res[-1].inner)
                if len(args) == 3:
                    a2 = self.resolve(args[2])
                    if len(a2) == 1 and a2[0].kind == "number":
                        try:
                            return int(a2[0].text, 0)
                        except ValueError:
                            return 0
        return 0

    def go_labels(self, x: Site, expr: list[_GoTok], tags: bool) -> None:
        type_toks, brace = self._is_composite_lit(expr)
        if brace is None:
            return
        for elt in _split_commas(brace):
            if self.budget < 0:
                return
            k_toks, v_toks = _split_kv(elt)
            if k_toks is not None:
                key = self.literal(k_toks)
                if self.go_raw(v_toks):
                    x.raw = True
            else:
                key = self.literal(elt)
                if tags:
                    if not key:
                        # Binary expr e.g. "uuid:"+id or call e.g. fmt.Sprintf("uuid:%s", id)
                        plus_idx = next((i for i, tk in enumerate(elt) if tk.is_op("+")), -1)
                        if plus_idx > 0:
                            key = self.literal(elt[:plus_idx])
                        elif len(elt) >= 2 and elt[-1].is_op("("):
                            cargs = _split_commas(elt[-1].inner)
                            if cargs:
                                key = self.literal(cargs[0])
                    key = key.split(":", 1)[0]
                    if self.go_raw(elt):
                        x.raw = True
            self.budget -= len(key) + 1
            x.labels.append(key)

    def _call_target(self, ts: list[_GoTok], paren_idx: int) -> tuple[str, str, tuple[int, int]]:
        """Return (call_name, owner_selector, (start_line, start_col))."""
        if paren_idx == 0 or ts[paren_idx - 1].kind != "ident":
            return "", "", (ts[paren_idx].line, ts[paren_idx].col)
        fn = ts[paren_idx - 1]
        start = paren_idx - 1
        owner_parts: list[str] = []
        j = paren_idx - 1
        while j >= 2 and ts[j - 1].is_op(".") and ts[j - 2].kind == "ident":
            owner_parts.append(ts[j - 2].text)
            j -= 2
            start = j
        # If preceded by ). or ]. keep walking start token for chained calls' position
        if j >= 2 and ts[j - 1].is_op(".") and ts[j - 2].kind == "group":
            owner_parts.clear()
        owner_parts.reverse()
        return fn.text, ".".join(owner_parts), (ts[start].line, ts[start].col)

    def inspect(self, ts: list[_GoTok]) -> None:
        if self.budget < 0:
            return
        i = 0
        n = len(ts)
        while i < n:
            if self.budget < 0:
                return
            t = ts[i]
            if t.is_op("(") and i > 0 and ts[i - 1].kind == "ident":
                args = _split_commas(t.inner)
                if args:
                    self._check_call(ts, i, args)
                if self.budget < 0:
                    return
                self.inspect(t.inner)
            elif t.kind == "group" and t.inner:
                self.inspect(t.inner)
            i += 1

    def _check_call(self, ts: list[_GoTok], paren_idx: int, args: list[list[_GoTok]]) -> None:
        name, owner, (line, col) = self._call_target(ts, paren_idx)
        if not name:
            return
        x = Site(line=line, col=col)

        if name in _PROM_CTORS:
            x.histogram = "Histogram" in name
            _tt, brace = self._is_composite_lit(args[0])
            if brace is not None:
                for elt in _split_commas(brace):
                    k_toks, v_toks = _split_kv(elt)
                    if k_toks is None:
                        continue
                    kname = _selector_chain(k_toks)
                    if kname == "Name":
                        x.dynamic = self.dynamic_name(v_toks)
                    elif kname == "Buckets":
                        x.buckets = self.bucket_count(v_toks)
                    elif kname == "ConstLabels":
                        self.go_labels(x, v_toks, False)
            if len(args) > 1:
                self.go_labels(x, args[1], False)

        elif name == "WithAttributes":
            for arg in args:
                if len(arg) >= 2 and arg[-1].is_op("("):
                    _cname, pkg, _p = self._call_target(arg, len(arg) - 1)
                    if pkg in self.aliases:
                        x.labels.append("")

        elif name in _ATTR_FUNCS:
            if owner not in self.aliases or len(args) < 2:
                return
            key = self.literal(args[0])
            self.budget -= len(key) + 1
            x.labels.append(key)
            x.raw = self.go_raw(args[1])

        elif name in _LABEL_FUNCS:
            for arg in args:
                if name == "WithLabelValues":
                    if self.go_raw(arg):
                        x.raw = True
                else:
                    tt, brace = self._is_composite_lit(arg)
                    if tt is not None and brace is not None and _selector_chain(tt).endswith("Labels"):
                        self.go_labels(x, arg, False)

        elif name in _STATSD_FUNCS:
            idx = 1 if name in ("Incr", "Decr") else 2
            if len(args) <= idx:
                return
            if not stats_owner(owner):
                tt, brace = self._is_composite_lit(args[idx])
                if brace is None or tt is None or not self._is_slice_type(tt):
                    return
            x.dynamic = self.dynamic_name(args[0])
            self.go_labels(x, args[idx], True)

        elif name in _OTEL_INSTR_FUNCS:
            x.dynamic = self.dynamic_name(args[0])

        else:
            return

        if self.budget < 0:
            return
        self.src.check(x)


def scan_go(src: Source, code: str, snippet: bool) -> None:
    tokens = _GoLexer(code, src.file).read()
    if not snippet:
        if len(tokens) < 2 or not tokens[0].is_ident("package") or tokens[1].kind != "ident":
            line = tokens[0].line if tokens else 1
            raise ValueError(f"invalid Go in {src.file} near line {line}")
    aliases = _extract_imports(tokens)
    env: dict[str, list[_GoTok]] = {}
    _collect_bindings(tokens, env)
    analyzer = _GoAnalyzer(src, aliases, env)
    analyzer.inspect(tokens)
    if analyzer.budget < 0:
        raise ValueError(f"{src.file}: expanded label limit exceeded")
