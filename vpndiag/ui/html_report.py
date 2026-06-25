"""Self-contained HTML report generator for VPN diagnostics.

Produces a single HTML file with all CSS and JS inlined so it can be
attached to IT tickets or emailed without external dependencies.
"""

from __future__ import annotations

import html
import json
import os
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any

from vpndiag.analysis.correlator import AnalysisResult
from vpndiag.reporting.models import CheckResult, CheckStatus, DiagnosticReport
from vpndiag.utils.privacy import sanitize_report

# Maps check-name prefixes to human-readable category labels.
_CATEGORY_PREFIXES: list[tuple[str, str]] = [
    ("wifi", "Network"),
    ("dns", "Network"),
    ("http", "Network"),
    ("gateway", "Network"),
    ("captive", "Network"),
    ("vpn_", "VPN"),
    ("sentinelone", "Endpoint"),
    ("endpoint", "Endpoint"),
    ("network_ext", "Endpoint"),
    ("firewall", "Firewall"),
    ("pf", "Firewall"),
    ("macos", "Firewall"),
]

# Status badge labels and colours.
_STATUS_COLORS: dict[str, str] = {
    "PASS": "#22c55e",
    "FAIL": "#ef4444",
    "WARN": "#f59e0b",
    "SKIPPED": "#6b7280",
    "ERROR": "#dc2626",
}

_STATUS_ICONS: dict[str, str] = {
    "PASS": "&#x2714;",    # ✔
    "FAIL": "&#x2718;",    # ✘
    "WARN": "&#x26A0;",    # ⚠
    "SKIPPED": "&#x23ED;", # ⏭
    "ERROR": "&#x25CF;",   # ●
}

# Short labels for the summary cards.
_CARD_LABELS: dict[str, str] = {
    "PASS": "PASS",
    "FAIL": "FAIL",
    "WARN": "WARN",
    "SKIPPED": "SKIP",
}


def _esc(value: Any) -> str:
    """HTML-escape a value, converting non-strings first."""
    return html.escape(str(value))


def _categorize_check(name: str) -> str:
    """Return the category label for a check name."""
    lower = name.lower()
    for prefix, category in _CATEGORY_PREFIXES:
        if lower.startswith(prefix):
            return category
    return "Other"


def _group_checks(checks: list[dict[str, Any]]) -> OrderedDict[str, list[dict[str, Any]]]:
    """Group check dicts by category, preserving insertion order."""
    groups: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for check in checks:
        cat = _categorize_check(check.get("name", ""))
        groups.setdefault(cat, []).append(check)
    return groups


def _count_statuses(checks: list[dict[str, Any]]) -> dict[str, int]:
    """Count occurrences of each status value across checks."""
    counts: dict[str, int] = {"PASS": 0, "FAIL": 0, "WARN": 0, "SKIPPED": 0, "ERROR": 0}
    for check in checks:
        status = check.get("status", "ERROR")
        if status in counts:
            counts[status] += 1
    return counts


def _category_has_fail(checks: list[dict[str, Any]]) -> bool:
    """Return True if any check in the list has FAIL status."""
    return any(c.get("status") == "FAIL" for c in checks)


def _build_verdict_summary(analysis: AnalysisResult) -> str:
    """Build a one-line verdict summary string."""
    if analysis.interference_detected:
        component = analysis.interfering_component or "unknown component"
        return f"Interference detected ({analysis.confidence} confidence): {component}"
    return "No VPN interference detected."


def _render_css() -> str:
    """Return the full inline CSS block."""
    return """\
:root {
    --color-pass: #22c55e;
    --color-fail: #ef4444;
    --color-warn: #f59e0b;
    --color-skip: #6b7280;
    --color-error: #dc2626;
    --bg: #ffffff;
    --bg-card: #f9fafb;
    --bg-detail: #f3f4f6;
    --text: #111827;
    --text-muted: #6b7280;
    --border: #e5e7eb;
}

@media (prefers-color-scheme: dark) {
    :root {
        --bg: #1a1a2e;
        --bg-card: #16213e;
        --bg-detail: #0f3460;
        --text: #e2e8f0;
        --text-muted: #94a3b8;
        --border: #334155;
    }
}

*, *::before, *::after { box-sizing: border-box; }

body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 16px;
    line-height: 1.6;
}

.container { max-width: 800px; margin: 0 auto; }

h1 {
    font-size: 1.5rem;
    margin: 0 0 4px 0;
}

.header-meta {
    color: var(--text-muted);
    font-size: 0.85rem;
    margin-bottom: 24px;
}

/* Verdict card */
.verdict {
    padding: 24px;
    border-radius: 12px;
    color: #fff;
    margin-bottom: 24px;
}

.verdict-clean  { background: var(--color-pass); }
.verdict-alert  { background: var(--color-fail); }

.verdict h2 {
    margin: 0 0 8px 0;
    font-size: 1.25rem;
}

.verdict .confidence {
    font-size: 0.9rem;
    opacity: 0.9;
    margin-bottom: 4px;
}

.verdict .component {
    font-size: 0.9rem;
    opacity: 0.9;
    margin-bottom: 8px;
}

.verdict .summary {
    font-size: 1.05rem;
    font-weight: 600;
}

.verdict-actions {
    margin-top: 12px;
}

.btn-copy {
    background: rgba(255,255,255,0.2);
    color: #fff;
    border: 1px solid rgba(255,255,255,0.4);
    padding: 6px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.8rem;
}

.btn-copy:hover { background: rgba(255,255,255,0.35); }

/* Summary cards */
.summary-cards {
    display: flex;
    gap: 12px;
    margin-bottom: 24px;
    flex-wrap: wrap;
}

.summary-card {
    flex: 1 1 0;
    min-width: 80px;
    text-align: center;
    padding: 16px 8px;
    border-radius: 10px;
    background: var(--bg-card);
    border: 1px solid var(--border);
}

.summary-card .count {
    font-size: 2rem;
    font-weight: 700;
    line-height: 1;
}

.summary-card .label {
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    margin-top: 4px;
    letter-spacing: 0.05em;
}

/* Section controls */
.section-controls {
    margin-bottom: 12px;
    display: flex;
    justify-content: flex-end;
}

.btn-toggle {
    background: var(--bg-card);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 6px 14px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 0.8rem;
}

.btn-toggle:hover { background: var(--bg-detail); }

/* Category groups */
.category-group {
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 12px;
    overflow: hidden;
}

.category-group summary {
    padding: 12px 16px;
    font-weight: 600;
    font-size: 1rem;
    cursor: pointer;
    background: var(--bg-card);
    list-style: none;
    display: flex;
    align-items: center;
    gap: 8px;
}

.category-group summary::-webkit-details-marker { display: none; }

.category-group summary::before {
    content: "\\25B6";
    font-size: 0.7rem;
    transition: transform 0.15s;
}

.category-group[open] > summary::before {
    transform: rotate(90deg);
}

/* Check items */
.check-item {
    padding: 10px 16px;
    border-top: 1px solid var(--border);
    cursor: pointer;
    transition: background 0.1s;
}

.check-item:hover { background: var(--bg-detail); }

.check-header {
    display: flex;
    align-items: center;
    gap: 10px;
}

.status-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    color: #fff;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    flex-shrink: 0;
}

.check-name {
    font-weight: 500;
    font-size: 0.9rem;
}

.check-message {
    color: var(--text-muted);
    font-size: 0.82rem;
    margin-left: auto;
    text-align: right;
    flex-shrink: 0;
    max-width: 50%;
}

.check-details {
    display: none;
    margin-top: 8px;
    padding: 8px 12px;
    background: var(--bg-detail);
    border-radius: 6px;
    font-size: 0.82rem;
}

.check-details.open { display: block; }

.check-details table {
    width: 100%;
    border-collapse: collapse;
}

.check-details th,
.check-details td {
    text-align: left;
    padding: 4px 8px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
}

.check-details th {
    font-weight: 600;
    white-space: nowrap;
    width: 30%;
}

.check-details td {
    word-break: break-word;
}

/* Recommendations */
.recommendations {
    margin-bottom: 24px;
}

.recommendations h2 {
    font-size: 1.15rem;
    margin-bottom: 12px;
}

.rec-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 8px;
    display: flex;
    gap: 10px;
    align-items: baseline;
}

.rec-number {
    font-weight: 700;
    font-size: 1.1rem;
    color: var(--text-muted);
    flex-shrink: 0;
}

.rec-card:first-child {
    border-left: 4px solid var(--color-warn);
}

.rec-card:first-child .rec-number { color: var(--color-warn); }

/* Footer */
.footer {
    margin-top: 32px;
    padding-top: 16px;
    border-top: 1px solid var(--border);
    color: var(--text-muted);
    font-size: 0.78rem;
}

/* Print styles */
@media print {
    body { background: #fff; color: #000; }
    .verdict { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .summary-card { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .status-badge { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .btn-copy, .btn-toggle, .section-controls { display: none !important; }
    .category-group { break-inside: avoid; }
    .category-group[open] > summary ~ * { display: block; }
    .check-details { display: block !important; }
}

/* Responsive */
@media (max-width: 500px) {
    .summary-cards { gap: 6px; }
    .summary-card { padding: 10px 4px; }
    .summary-card .count { font-size: 1.5rem; }
    .check-message { max-width: 40%; font-size: 0.75rem; }
}"""


def _render_js() -> str:
    """Return the inline JavaScript block."""
    return """\
function toggleAllSections(expand) {
    var groups = document.querySelectorAll('.category-group');
    for (var i = 0; i < groups.length; i++) {
        groups[i].open = expand;
    }
}

function toggleDetails(el) {
    var details = el.querySelector('.check-details');
    if (details) {
        details.classList.toggle('open');
    }
}

function copyVerdict() {
    var el = document.getElementById('verdict-text');
    if (!el) return;
    var text = el.textContent || el.innerText;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function() {
            var btn = document.getElementById('btn-copy-verdict');
            if (btn) {
                var orig = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(function() { btn.textContent = orig; }, 1500);
            }
        });
    } else {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        var btn = document.getElementById('btn-copy-verdict');
        if (btn) {
            var orig = btn.textContent;
            btn.textContent = 'Copied!';
            setTimeout(function() { btn.textContent = orig; }, 1500);
        }
    }
}"""


def _render_details_table(details: dict[str, Any]) -> str:
    """Render a key-value details dict as an HTML table."""
    if not details:
        return ""
    rows: list[str] = []
    for key, value in details.items():
        rows.append(
            f"<tr><th>{_esc(key)}</th><td>{_esc(value)}</td></tr>"
        )
    return f'<table>{"".join(rows)}</table>'


def _render_check_item(check: dict[str, Any]) -> str:
    """Render a single check result as an HTML block."""
    status = check.get("status", "ERROR")
    color = _STATUS_COLORS.get(status, _STATUS_COLORS["ERROR"])
    icon = _STATUS_ICONS.get(status, _STATUS_ICONS["ERROR"])
    name = _esc(check.get("name", "Unknown"))
    message = _esc(check.get("message", ""))
    details = check.get("details", {})

    details_html = ""
    if details:
        details_html = (
            f'<div class="check-details">'
            f"{_render_details_table(details)}"
            f"</div>"
        )

    onclick = ' onclick="toggleDetails(this)"' if details else ""

    return (
        f'<div class="check-item"{onclick}>'
        f'<div class="check-header">'
        f'<span class="status-badge" style="background:{color}">'
        f"{icon} {_esc(status)}</span>"
        f'<span class="check-name">{name}</span>'
        f'<span class="check-message">{message}</span>'
        f"</div>"
        f"{details_html}"
        f"</div>"
    )


def _render_category_group(
    category: str,
    checks: list[dict[str, Any]],
) -> str:
    """Render a collapsible category group."""
    has_fail = _category_has_fail(checks)
    open_attr = " open" if has_fail else ""
    items = "".join(_render_check_item(c) for c in checks)
    return (
        f'<details class="category-group"{open_attr}>'
        f"<summary>{_esc(category)} ({len(checks)})</summary>"
        f"{items}"
        f"</details>"
    )


def _format_timestamp(ts: str) -> str:
    """Try to format an ISO timestamp into a human-readable form."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(ts, fmt)
            return dt.strftime("%B %d, %Y at %H:%M:%S %Z").strip()
        except ValueError:
            continue
    return ts


def generate_html_report(
    report: DiagnosticReport,
    analysis: AnalysisResult,
    sanitize: bool = True,
) -> str:
    """Generate a complete HTML string for the diagnostic report.

    Parameters
    ----------
    report:
        The diagnostic report containing check results.
    analysis:
        The interference analysis result.
    sanitize:
        When ``True`` (default), sensitive fields are redacted via
        :func:`~vpndiag.utils.privacy.sanitize_report` before rendering.

    Returns
    -------
    str
        A self-contained HTML document string.
    """
    data = report.to_dict()
    if sanitize:
        data = sanitize_report(data)

    checks = data.get("checks", [])
    counts = _count_statuses(checks)
    grouped = _group_checks(checks)

    hostname = _esc(data.get("hostname", "N/A"))
    os_version = _esc(data.get("os_version", "N/A"))
    timestamp_raw = data.get("timestamp", "")
    timestamp_display = _esc(_format_timestamp(timestamp_raw))

    # Verdict
    verdict_summary = _build_verdict_summary(analysis)
    is_alert = analysis.interference_detected
    verdict_class = "verdict-alert" if is_alert else "verdict-clean"
    verdict_title = "Interference Detected" if is_alert else "No Interference Detected"
    confidence = _esc(analysis.confidence)
    component = _esc(analysis.interfering_component or "None")

    # Summary cards HTML
    card_order = ["PASS", "FAIL", "WARN", "SKIPPED"]
    summary_cards_html = ""
    for status_key in card_order:
        color = _STATUS_COLORS[status_key]
        label = _CARD_LABELS[status_key]
        count = counts.get(status_key, 0)
        summary_cards_html += (
            f'<div class="summary-card">'
            f'<div class="count" style="color:{color}">{count}</div>'
            f'<div class="label">{label}</div>'
            f"</div>"
        )

    # Category groups HTML
    groups_html = "".join(
        _render_category_group(cat, cat_checks)
        for cat, cat_checks in grouped.items()
    )

    # Recommendations HTML
    recs = analysis.recommendations or data.get("recommendations", [])
    recs_html = ""
    if recs:
        for i, rec in enumerate(recs, 1):
            recs_html += (
                f'<div class="rec-card">'
                f'<span class="rec-number">{i}.</span>'
                f"<span>{_esc(rec)}</span>"
                f"</div>"
            )
    else:
        recs_html = '<div class="rec-card"><span>No recommendations at this time.</span></div>'

    # Assemble full HTML document.
    return f"""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VPN Connectivity Diagnostics Report</title>
<style>
{_render_css()}
</style>
</head>
<body>
<div class="container">

<h1>VPN Connectivity Diagnostics Report</h1>
<div class="header-meta">
    {timestamp_display} &#x2022; {hostname} &#x2022; {os_version}
</div>

<div class="verdict {verdict_class}" id="verdict-text">
    <h2>{_esc(verdict_title)}</h2>
    <div class="confidence">Confidence: {confidence}</div>
    <div class="component">Component: {component}</div>
    <div class="summary">{_esc(verdict_summary)}</div>
    <div class="verdict-actions">
        <button class="btn-copy" id="btn-copy-verdict" onclick="copyVerdict()">Copy Summary</button>
    </div>
</div>

<div class="summary-cards">
    {summary_cards_html}
</div>

<div class="section-controls">
    <button class="btn-toggle" onclick="toggleAllSections(true)">Expand All</button>
    &nbsp;
    <button class="btn-toggle" onclick="toggleAllSections(false)">Collapse All</button>
</div>

{groups_html}

<div class="recommendations">
    <h2>Recommendations</h2>
    {recs_html}
</div>

<div class="footer">
    {hostname} &#x2022; {os_version} &#x2022; Report generated: {timestamp_display}
</div>

</div>
<script>
{_render_js()}
</script>
</body>
</html>
"""


def save_html_report(
    report: DiagnosticReport,
    analysis: AnalysisResult,
    output_dir: str,
    sanitize: bool = True,
) -> str:
    """Save HTML report to a file.

    Parameters
    ----------
    report:
        The diagnostic report containing check results.
    analysis:
        The interference analysis result.
    output_dir:
        Directory to write the report into. Created if it does not exist.
    sanitize:
        When ``True`` (default), sensitive fields are redacted before
        rendering.

    Returns
    -------
    str
        The absolute file path of the written report.
    """
    os.makedirs(output_dir, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"vpndiag-report-{ts}.html"
    path = os.path.join(output_dir, filename)

    content = generate_html_report(report, analysis, sanitize=sanitize)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)

    return path
