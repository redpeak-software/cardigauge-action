"""End-to-end verification of the standalone MIT CardiGauge PyPI & MCP package."""

from __future__ import annotations

import importlib.metadata
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import cardigauge
from cardigauge.mcp_server import PROTOCOL, SCAN_PATH, SCAN_SNIPPET, serve
from cardigauge.scan import scan, snippet

PKG_ROOT = Path(__file__).resolve().parents[1]

HANDSHAKE = (
    '{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local","version":"1"}}}\n'
    '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
)


def _cli_cmd() -> list[str]:
    exe = shutil.which("cardigauge")
    if exe:
        return [exe]
    return [sys.executable, "-m", "cardigauge.cli"]


def _mcp_cmd() -> list[str]:
    exe = shutil.which("cardigauge-mcp")
    if exe:
        return [exe]
    return [sys.executable, "-m", "cardigauge.mcp_server"]


PATTERN_CASES = [
    ("nestedTags", "ts", 'datadog.increment("x",{tags:["user_id:"+id]})', "CG001"),
    ("collections", "python", "collections.Counter(counts.items())", ""),
    ("gaugeSet", "ts", "requests.set({user_id:id},1)", "CG001"),
    (
        "otelMany",
        "go",
        'metric.WithAttributes(attribute.String("a",v),attribute.String("b",v),attribute.String("c",v),attribute.String("d",v),attribute.String("e",v),attribute.String("f",v))',
        "CG002",
    ),
    ("counter", "go", 'prometheus.NewCounterVec(prometheus.CounterOpts{Name:"hits"}, []string{"method","user_id"})', "CG001"),
    ("gauge", "go", 'names:=[]string{"session_id"}; p.NewGaugeVec(p.GaugeOpts{Name:"connections"},names)', "CG001"),
    ("formatter", "go", 'p.NewCounter(p.CounterOpts{Name:fmt.Sprintf("api_%s",uid)})', "CG002"),
    ("concat", "go", 'p.NewCounter(p.CounterOpts{Name:"api_"+uid})', "CG002"),
    ("six", "go", 'p.NewGaugeVec(p.GaugeOpts{}, []string{"a","b","c","d","e","f"})', "CG002"),
    ("path", "go", "hits.WithLabelValues(r.URL.Path).Inc()", "CG003"),
    ("map", "go", 'hits.With(prometheus.Labels{"path":r.URL.Path}).Inc()', "CG001,CG003"),
    ("alias", "go", 'package app\nimport attr "go.opentelemetry.io/otel/attribute"\nvar id = attr.String("trace_id", id)', "CG001"),
    ("otel", "go", 'attribute.String("http.route", r.URL.Path)', "CG003"),
    ("tags", "go", 'tags:=[]string{"uuid:"+id, "route:"+r.URL.Path}; statsd.Incr("q",tags,1)', "CG001,CG003"),
    ("linear", "go", 'p.NewHistogramVec(p.HistogramOpts{Buckets:p.LinearBuckets(0,.1,16)}, []string{"ip"})', "CG001,CG004"),
    ("literal", "go", 'p.NewHistogramVec(p.HistogramOpts{Buckets:[]float64{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}}, []string{"email"})', "CG001,CG004"),
    ("fifteen", "go", 'p.NewHistogramVec(p.HistogramOpts{Buckets:p.LinearBuckets(0,.1,15)}, []string{"ip"})', "CG001"),
    ("safe", "go", 'p.NewHistogramVec(p.HistogramOpts{Buckets:p.LinearBuckets(0,.1,45)}, []string{"route"})', ""),
    ("python", "python", 'Counter("hits", "help", ["order_id","route"])', "CG001"),
    ("tuple", "py", 'Gauge("x", "help", labelnames=(\'customer_id\',))', "CG001"),
    ("multiline", "py", "Counter(\n 'hits', # labels\n 'doc', ['method', 'token'],\n)", "CG001"),
    ("named", "py", 'Counter(name=f"work_{user}",documentation="x")', "CG002"),
    ("format", "py", 'Counter("count_{}".format(uid), "doc")', "CG002"),
    ("raw", "py", "h.labels(route=request.path).inc()", "CG003"),
    ("rawFstringUrlPath", "py", 'statsd.increment("jobs",tags=[f"route:{request.url.path}"])', "CG003"),
    ("pythonTags", "py", 'statsd.increment("jobs",tags=[f"user_id:{user}"])', "CG001"),
    ("pythonOtel", "py", 'counter.add(1, attributes={"user_id": uid})', "CG001"),
    ("pythonHist", "py", 'Histogram("x","help",["query"],buckets=[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16])', "CG001,CG004"),
    ("typescript", "typescript", "new Counter({ name: `api_${uid}`, labelNames: ['pod_ip'] })", "CG001,CG002"),
    ("generic", "ts", "new client.Counter<'email' | 'env'>({ name:'jobs',labelNames:['email','env'] })", "CG001"),
    ("genericOwner", "ts", 'statsd.increment<\'a\'>("jobs", {tags:["user_id:"+id]})', "CG001"),
    ("tsTags", "ts", 'statsd.gauge("jobs",1,{ trace_id: trace, route: req.url })', "CG001,CG003"),
    ("jsLabels", "js", "hits.labels(req.url).inc()", "CG003"),
    ("jsOtel", "js", "counter.add(1, { 'user.id': id, 'http.route': req.url })", "CG001,CG003"),
    ("jsBuckets", "js", 'new Histogram({name:"h",buckets:linearBuckets(0,1,16),labelNames:["session_id"]})', "CG001,CG004"),
    ("sixTS", "ts", 'new Gauge({name:"x", labelNames:[\'a\',\'b\',\'c\',\'d\',\'e\',\'f\']})', "CG002"),
    ("regex", "promql", 'sum(rate(x{job =~ ".*"}[1m]))', "CG005"),
    ("suffix", "promql", "sum(x) by (customer_id)", "CG005"),
    ("folded", "yaml", "- alert: Foo\n  expr: >-\n    sum by (zone,\n            request_id) (x)\n  for: 2m", "CG005"),
    ("quoted", "yml", 'expr: "sum(x{service=~\\".*\\"})"', "CG005"),
    ("comment", "go", '// attribute.String("email", id)\nhits.WithLabelValues(r.Pattern)', ""),
    ("unrelated", "go", 'log.Print(r.URL.Path); options.String("user_id","", "usage")', ""),
    ("docstring", "py", '"""Counter(\'jobs\',\'help\',[\'email\'])"""', ""),
    ("cleanPython", "py", 'Counter("jobs","user_id",["a","b","c","d","e"]).labels(request.url_rule.rule)', ""),
    ("comments", "ts", "/* hits.labels(req.url) */ const s = 'user_id'; // statsd.increment(`name_${id}`)", ""),
    ("cleanTS", "ts", "hits.inc({ route:req.route.path }); log.info({path:req.url})", ""),
    ("set", "js", "seen.add({user_id:id})", ""),
    ("metadata", "yaml", "alert: X\nannotations:\n  summary: 'sum by (email)'\nexpr: x # by (user_id)", ""),
    ("bounded", "promql", 'sum by (route) (x{job=~"api.*"})', ""),
    ("quotedText", "promql", 'sum(x{job="by (user_id)"})', ""),
]


@pytest.mark.parametrize("name,lang,code,want", PATTERN_CASES, ids=[c[0] for c in PATTERN_CASES])
def test_patterns(name, lang, code, want):
    report = snippet(lang, code)
    for f in report.findings:
        assert f.line >= 1 and f.column >= 1 and f.severity == "high" and f.advice
    got = ",".join(f.rule for f in report.findings)
    assert got == want, f"{name}: got {got!r}, want {want!r}"


@pytest.mark.parametrize(
    "key",
    "user_id customer_id request_id trace_id session_id order_id email ip uuid token timestamp pod_ip url path query".split(),
)
def test_risky_keys(key):
    report = snippet("go", f'attribute.String("{key}", value)')
    assert [f.rule for f in report.findings] == ["CG001"]


def test_cost_and_cap():
    r = snippet("go", 'p.NewHistogramVec(p.HistogramOpts{Buckets:p.LinearBuckets(0,1,17)},[]string{"user_id","route"})')
    assert [f.rule for f in r.findings] == ["CG001", "CG004"]
    assert [f.site_multiplier for f in r.findings] == [80000, 80000]
    assert r.synthetic.to_dict() == {
        "risky_sites": 1,
        "active_series": 80000,
        "mean_multiplier": 80000.0,
        "peak_multiplier": 80000,
        "datadog_usd_month": 4000.0,
        "grafana_cloud_usd_month": 640.0,
        "capped": False,
    }

    capped = snippet("py", 'Counter("x","doc",["user_id","order_id","session_id","email"])')
    assert capped.synthetic.capped is True
    assert capped.synthetic.series == 1_000_000_000


@pytest.mark.parametrize(
    "lang,code",
    [
        ("go", '// test\nattribute.String("email", v)'),
        ("js", "// test\nhits.inc({route:req.url})"),
        ("yaml", "expr: |\n  sum by (user_id) (hits)"),
    ],
)
def test_line_numbers(lang, code):
    r = snippet(lang, code)
    assert len(r.findings) == 1
    assert r.findings[0].line == 2


def test_scope_confinement(tmp_path, monkeypatch):
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("pass\n", encoding="utf-8")
    (src_dir / "link.py").symlink_to("../outside.py")
    (src_dir / "broken.go").write_text("missing package\n", encoding="utf-8")
    monkeypatch.chdir(src_dir)
    for bad in ("../outside.py", str(outside), "link.py", "broken.go", "missing"):
        with pytest.raises((ValueError, OSError)):
            scan(bad, confined=True)


def _rpc(payload: str) -> list[dict]:
    out = io.StringIO()
    serve(io.StringIO(payload), out)
    return [json.loads(line) for line in out.getvalue().strip().splitlines() if line.strip()]


def test_mcp_protocol_and_tools(tmp_path, monkeypatch):
    (tmp_path / "metrics.py").write_text('from prometheus_client import Counter\nCounter("hits", "h", ["user_id"])\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    got = _rpc(
        HANDSHAKE
        + '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
        + '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cardigauge_scan_path","arguments":{"path":"."}}}\n'
        + '{"jsonrpc":"2.0","id":"code","method":"tools/call","params":{"name":"cardigauge_scan_snippet","arguments":{"language":"go","code":"attribute.String(\\"email\\",addr)"}}}\n'
        + '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}\n'
        + '{"jsonrpc":"2.0","id":5,"method":"ping"}\n'
    )
    assert len(got) == 5
    assert got[0]["id"] == "init"
    assert got[0]["result"]["protocolVersion"] == PROTOCOL
    assert got[0]["result"]["serverInfo"] == {"name": "cardigauge", "version": "1.0.1"}

    tools = got[1]["result"]["tools"]
    assert [t["name"] for t in tools] == [SCAN_PATH, SCAN_SNIPPET]
    assert all(t["annotations"]["readOnlyHint"] is True for t in tools)

    assert got[2]["result"]["isError"] is False
    assert got[2]["result"]["structuredContent"]["files_scanned"] == 1
    assert got[3]["id"] == "code"
    assert got[3]["result"]["isError"] is False
    assert got[3]["result"]["structuredContent"]["findings"][0]["rule"] == "CG001"
    assert got[4]["id"] == 5


@pytest.mark.parametrize(
    "payload,code",
    [
        ("{", -32700),
        ('{"id":1}', -32600),
        ('{"jsonrpc":"2.0","id":1,"method":"other"}', -32601),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other"}}', -32602),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cardigauge_scan_snippet","arguments":{"language":"go"}}}', -32602),
        ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cardigauge_scan_path","arguments":{"path":"../.."}}}', 0),
    ],
)
def test_mcp_failures(payload, code):
    got = _rpc(HANDSHAKE + payload + "\n")
    assert len(got) == 2
    if code == 0:
        assert got[1]["result"]["isError"] is True
    else:
        assert got[1]["error"]["code"] == code


@pytest.mark.parametrize("ver", ["2024-11-05", "2025-03-26", "2025-06-18", "unknown"])
def test_mcp_version_negotiation(ver):
    got = _rpc(HANDSHAKE.replace(PROTOCOL, ver))
    want = PROTOCOL if ver == "unknown" else ver
    assert got[0]["result"]["protocolVersion"] == want


def test_mcp_before_initialize():
    got = _rpc('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n')
    assert got[0]["error"]["code"] == -32002


def test_cli_and_mcp_subprocesses(tmp_path):
    bad_py = tmp_path / "bad.py"
    bad_py.write_text('Counter("hits", "h", ["user_id"])\n', encoding="utf-8")
    good_py = tmp_path / "good.py"
    good_py.write_text('Counter("hits", "h", ["route"])\n', encoding="utf-8")

    help_p = subprocess.run([*_cli_cmd(), "--help"], check=True, capture_output=True, text=True)
    assert "usage: cardigauge" in help_p.stdout

    ver_p = subprocess.run([*_cli_cmd(), "--version"], check=True, capture_output=True, text=True)
    assert ver_p.stdout.strip() == "cardigauge 1.0.1"

    rules_p = subprocess.run([*_cli_cmd(), "rules"], check=True, capture_output=True, text=True)
    assert "CG005" in rules_p.stdout

    fail_p = subprocess.run([*_cli_cmd(), "scan", str(bad_py), "--json", "--fail-on", "high"], capture_output=True, text=True)
    assert fail_p.returncode == 1
    data = json.loads(fail_p.stdout)
    assert data["files_scanned"] == 1 and data["findings"][0]["rule"] == "CG001"

    ok_p = subprocess.run([*_cli_cmd(), "scan", str(good_py), "--fail-on", "high"], check=True, capture_output=True, text=True)
    assert "0 high findings" in ok_p.stdout

    mcp_p = subprocess.run(
        _mcp_cmd(),
        input=HANDSHAKE
        + '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
        + '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cardigauge_scan_snippet","arguments":{"language":"python","code":"Counter(\\"x\\", \\"h\\", [\\"user_id\\"])"}}}\n',
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert mcp_p.stderr == ""
    replies = [json.loads(line) for line in mcp_p.stdout.splitlines()]
    assert len(replies) == 3
    assert replies[0]["result"]["serverInfo"]["name"] == "cardigauge"
    assert len(replies[1]["result"]["tools"]) == 2
    assert replies[2]["result"]["isError"] is False
    assert replies[2]["result"]["structuredContent"]["findings"][0]["rule"] == "CG001"


def test_mcp_registry_marker_and_mit_metadata():
    readme = (PKG_ROOT / "README.md").read_text(encoding="utf-8")
    assert "mcp-name: io.github.redpeak-software/cardigauge-action" in readme
    assert "https://redpeaksoftware.com/otel-check" in readme
    assert "https://apify.com/redpeaksoftware/" in readme

    lic = (PKG_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in lic
    assert "Red Peak Software LLC" in lic

    dist = importlib.metadata.distribution("cardigauge")
    assert dist.version == "1.0.1"
    assert not dist.requires
    meta_desc = dist.metadata.get_payload() or ""
    assert "mcp-name: io.github.redpeak-software/cardigauge-action" in meta_desc
