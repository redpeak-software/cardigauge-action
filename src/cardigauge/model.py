"""Core data structures, rules, and synthetic cardinality estimator."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    advice: str


RULES: tuple[Rule, ...] = (
    Rule(
        "CG001",
        "Unbounded label or tag",
        "Use a bounded group and keep IDs in logs or traces. Check alert dependencies before aggregating.",
    ),
    Rule(
        "CG002",
        "Dynamic name or six or more labels",
        "Use a fixed name and a small set of bounded dimensions.",
    ),
    Rule(
        "CG003",
        "Raw request path",
        "Use the router's matched route template.",
    ),
    Rule(
        "CG004",
        "Wide high-cardinality histogram",
        "Reduce finite buckets to SLO boundaries and bound the labels.",
    ),
    Rule(
        "CG005",
        "Broad PromQL selector or grouping",
        "Narrow the selector and preserve only required alert groups.",
    ),
)

_RISKY_KEYS = frozenset(
    {
        "userid",
        "customerid",
        "requestid",
        "traceid",
        "sessionid",
        "orderid",
        "email",
        "ip",
        "uuid",
        "token",
        "timestamp",
        "podip",
        "url",
        "path",
        "query",
        "httppath",
        "httpurl",
        "urlpath",
        "urlfull",
        "enduserid",
        "sessionkey",
    }
)

_RAW_PATHS = frozenset(
    {
        "r.URL.Path",
        "req.URL.Path",
        "request.URL.Path",
        "req.url",
        "request.url",
        "request.path",
        "req.path",
        "req.originalUrl",
        "request.url.path",
        "r.URL.RawQuery",
    }
)

_SEP_TABLE = str.maketrans("", "", "_-.")


def risky(key: str) -> bool:
    return key.translate(_SEP_TABLE).lower() in _RISKY_KEYS


def raw_path(value: str) -> bool:
    return value in _RAW_PATHS


def stats_owner(name: str) -> bool:
    n = name.lower()
    return (
        "stats" in n
        or "datadog" in n
        or "metric" in n
        or n in ("dd", "client", "dog")
    )


@dataclass
class Finding:
    file: str
    line: int
    column: int
    rule: str
    severity: str
    message: str
    advice: str
    site_multiplier: int = 0

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "advice": self.advice,
            "synthetic_site_multiplier": self.site_multiplier,
        }


@dataclass
class Estimate:
    sites: int = 0
    series: int = 0
    multiplier: float = 0.0
    max_multiplier: int = 0
    datadog: float = 0.0
    grafana: float = 0.0
    capped: bool = False

    def to_dict(self) -> dict:
        return {
            "risky_sites": self.sites,
            "active_series": self.series,
            "mean_multiplier": self.multiplier,
            "peak_multiplier": self.max_multiplier,
            "datadog_usd_month": self.datadog,
            "grafana_cloud_usd_month": self.grafana,
            "capped": self.capped,
        }


@dataclass
class Report:
    files: int = 0
    findings: list[Finding] = field(default_factory=list)
    synthetic: Estimate = field(default_factory=Estimate)

    def to_dict(self) -> dict:
        return {
            "files_scanned": self.files,
            "findings": [f.to_dict() for f in self.findings],
            "synthetic_estimate": self.synthetic.to_dict(),
        }


@dataclass
class Site:
    line: int
    col: int
    labels: list[str] = field(default_factory=list)
    raw: bool = False
    dynamic: bool = False
    histogram: bool = False
    buckets: int = 0
    query: str = ""


class Source:
    def __init__(self, report: Report, file: str) -> None:
        self.report = report
        self.file = file

    def check(self, x: Site) -> None:
        keys = [k for k in x.labels if risky(k)]
        before = len(self.report.findings)

        def add(rule_num: int, msg: str) -> None:
            rule = RULES[rule_num - 1]
            self.report.findings.append(
                Finding(
                    file=self.file,
                    line=x.line,
                    column=x.col,
                    rule=rule.id,
                    severity="high",
                    message=msg,
                    advice=rule.advice,
                    site_multiplier=0,
                )
            )

        if x.query:
            add(5, x.query)
        else:
            if keys:
                add(1, "Unbounded keys: " + ", ".join(keys))
            if x.dynamic or len(x.labels) >= 6:
                msg = f"{len(x.labels)} labels on one metric"
                if x.dynamic:
                    msg = "Dynamic metric name. " + msg
                add(2, msg)
            if x.raw:
                add(3, "Raw HTTP path used as a label value")
            if x.histogram and x.buckets > 15 and (keys or x.raw or len(x.labels) >= 6):
                add(4, f"{x.buckets} finite histogram buckets with high-cardinality labels")

        if len(self.report.findings) == before:
            return

        # Each site contributes once. A raw path can be the value of an already risky key.
        unbounded = len(keys)
        if (x.raw or x.query) and unbounded == 0:
            unbounded += 1
        bounded = len(x.labels) - unbounded
        if x.dynamic:
            unbounded += 1

        est = self.report.synthetic
        limit = 1_000_000_000
        count = 1

        def multiply(n: int) -> None:
            nonlocal count
            if n > limit // count:
                count = limit
                est.capped = True
            else:
                count *= n

        for _ in range(unbounded):
            multiply(1000)
        for _ in range(max(0, bounded)):
            multiply(4)
        if x.histogram and x.buckets > 0:
            multiply(x.buckets + 3)

        for idx in range(before, len(self.report.findings)):
            self.report.findings[idx].site_multiplier = count

        est.sites += 1
        est.series += count
        if count > est.max_multiplier:
            est.max_multiplier = count
        est.multiplier = est.series / est.sites
        est.datadog = est.series / 20
        est.grafana = est.series / 125
