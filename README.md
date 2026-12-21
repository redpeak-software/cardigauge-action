# CardiGauge

mcp-name: io.github.redpeak-software/cardigauge-action

[![PyPI](https://img.shields.io/pypi/v/cardigauge)](https://pypi.org/project/cardigauge/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://pypi.org/project/cardigauge/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://pypi.org/project/cardigauge/)

Offline OpenTelemetry, Prometheus, Datadog, and PromQL cardinality risk gate — available as a zero-dependency Python CLI and a read-only stdio MCP server.

CardiGauge scans Go, Python, JavaScript, TypeScript, YAML alert/recording rules, and PromQL files locally without installing project dependencies, executing target code, or making network calls.

## Install

```bash
pip install cardigauge
```

Or run directly with `uvx`:

```bash
uvx cardigauge --help
uvx --from cardigauge cardigauge-mcp
```

## CLI Quickstart

Scan a source file or directory:

```bash
cardigauge scan src/
cardigauge scan src/ --json --fail-on high
cardigauge scan rules/alerts.yml --markdown --fail-on high
```

List all five built-in cardinality rules (`CG001`–`CG005`):

```bash
cardigauge rules
```

Exit codes:
- `0`: Report produced (default `--fail-on none`, or zero findings with `--fail-on high`).
- `1`: One or more high-severity findings with `--fail-on high`.
- `2`: Usage or scan error (including malformed Go or no supported files).

## Built-In Rules

| Rule | Triggers | Recommended Change |
|---|---|---|
| `CG001` | Unbounded keys (`user_id`, `customer_id`, `request_id`, `trace_id`, `session_id`, `order_id`, `email`, `ip`, `uuid`, `token`, `timestamp`, `pod_ip`, `url`, `path`, `query`, etc.) | Keep IDs in logs or traces and use bounded categories for metrics. |
| `CG002` | Dynamic metric names or six or more labels on a single metric | Use a fixed metric name and a small set of bounded dimensions. |
| `CG003` | Raw HTTP request paths (`r.URL.Path`, `request.path`, `req.url`, etc.) as label values | Use the router's matched route template (for example `/orders/{id}`). |
| `CG004` | More than 15 explicit finite histogram buckets combined with high-cardinality labels | Reduce finite buckets to SLO boundaries and bound the labels. |
| `CG005` | Match-all regex (`=~".*"`) or unbounded `by (...)` grouping in PromQL / YAML alert rules | Narrow selectors and preserve only required alert groups. |

All cost figures in `synthetic_estimate` are illustrative synthetic scenarios (1,000 values per unbounded key/dynamic name, 4 per bounded label, `B + 3` per histogram bucket set, capped at 1,000,000,000 series per site) and do not represent measured vendor billing.

## MCP Server Quickstart (stdio)

Start the read-only stdio MCP server:

```bash
cardigauge-mcp
```

(Or run `cardigauge mcp`.)

Exposed read-only MCP tools:
- `cardigauge_scan_path`: Scan a relative file or directory within the server working directory for cardinality risk.
- `cardigauge_scan_snippet`: Scan Go, Python, TypeScript, JavaScript, PromQL, or YAML source for cardinality risk.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "cardigauge": {
      "command": "cardigauge-mcp",
      "args": []
    }
  }
}
```

## Browser Checker & Automation Tools

- Try the browser-side OpenTelemetry cardinality checker (`connect-src 'none'`): [https://redpeaksoftware.com/otel-check](https://redpeaksoftware.com/otel-check)
- Offline bundle & team guides on itch.io (`$29` one-time): [https://redpeaksoftware.itch.io/cardigauge-cardinality-guard](https://redpeaksoftware.itch.io/cardigauge-cardinality-guard)
- Read the OTel & Prometheus cardinality CI playbook on DEV.to: [Why Datadog & Grafana Cloud Bills Explode Overnight](https://dev.to/redpeaksoftware/why-datadog-grafana-cloud-bills-explode-overnight-catching-high-cardinality-opentelemetry--7e0)
- **Cloud Warehouse FinOps (Live):** [QueryTroll Founding Team (`$199/mo` / `$1,990/yr` via Paddle)](https://querytroll.com/pricing) — zero-credential Snowflake & BigQuery SQL/dbt PR cost gate ([Free MIT GitHub Action](https://github.com/marketplace/actions/querytroll-sql-cost-gate) · [`querytroll-go`](https://github.com/redpeak-software/querytroll-go))
- **Free Browser MCP & `SKILL.md` Security Scanner:** [https://redpeaksoftware.com/mcp-audit](https://redpeaksoftware.com/mcp-audit) · `pip install -U canarycell && canarycell scan-skills`
- Explore Red Peak Software automation actors on Apify: [https://apify.com/redpeaksoftware/](https://apify.com/redpeaksoftware/)
- Browse Red Peak Software open-source Actions on GitHub: [https://github.com/redpeak-software](https://github.com/redpeak-software)

## Independence & License

CardiGauge is an independent product by Red Peak Software LLC and is not affiliated with or endorsed by OpenTelemetry, CNCF, Prometheus, Datadog, Grafana Labs, or GitHub.

Licensed under the [MIT License](LICENSE).
