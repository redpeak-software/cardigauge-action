"""CardiGauge: offline OpenTelemetry, Prometheus, Datadog, and PromQL cardinality risk gate."""

from .model import RULES, Estimate, Finding, Report, Rule
from .scan import scan, snippet

__version__ = "1.0.1"

__all__ = [
    "RULES",
    "Estimate",
    "Finding",
    "Report",
    "Rule",
    "__version__",
    "scan",
    "snippet",
]
