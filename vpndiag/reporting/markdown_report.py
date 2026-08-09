"""Markdown report generation and persistence."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from vpndiag.reporting.models import CheckStatus, DiagnosticReport
from vpndiag.utils.privacy import sanitize_report

_STATUS_ICONS: dict[CheckStatus, str] = {
    CheckStatus.PASS: "\u2705",      # ✅
    CheckStatus.FAIL: "\u274c",      # ❌
    CheckStatus.WARN: "\u26a0\ufe0f",  # ⚠️
    CheckStatus.ERROR: "\U0001f534",   # 🔴
    CheckStatus.SKIPPED: "\u23ed\ufe0f",  # ⏭️
}


def _count_statuses(
    report: DiagnosticReport,
) -> dict[CheckStatus, int]:
    """Return a mapping of status to count for *report.checks*."""

    counts: dict[CheckStatus, int] = {s: 0 for s in CheckStatus}
    for check in report.checks:
        counts[check.status] = counts.get(check.status, 0) + 1
    return counts


def generate_markdown_report(
    report: DiagnosticReport,
    sanitize: bool = True,
) -> str:
    """Render *report* as a full Markdown document.

    Sections
    --------
    - Executive Summary (pass/fail/warn counts)
    - Detailed Results (each check with a status icon)
    - Analysis (interference findings)
    - Recommendations
    - System Info footer

    Parameters
    ----------
    report:
        The diagnostic report to render.
    sanitize:
        When ``True`` (the default), sensitive fields are redacted
        before rendering.
    """

    data = report.to_dict()
    if sanitize:
        data = sanitize_report(data)

    counts = _count_statuses(report)
    lines: list[str] = []

    # Title
    lines.append("# VPN Connectivity Diagnostics Report")
    lines.append("")

    # Executive Summary
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"| Status | Count |")
    lines.append(f"|--------|-------|")
    for status in (
        CheckStatus.PASS,
        CheckStatus.FAIL,
        CheckStatus.WARN,
        CheckStatus.ERROR,
        CheckStatus.SKIPPED,
    ):
        icon = _STATUS_ICONS[status]
        lines.append(f"| {icon} {status.value} | {counts[status]} |")
    lines.append("")

    # Detailed Results
    lines.append("## Detailed Results")
    lines.append("")
    for check_data in data.get("checks", []):
        status_val = check_data.get("status", "ERROR")
        try:
            status_enum = CheckStatus(status_val)
        except ValueError:
            status_enum = CheckStatus.ERROR
        icon = _STATUS_ICONS[status_enum]
        name = check_data.get("name", "Unknown")
        message = check_data.get("message", "")

        lines.append(f"### {icon} {name}")
        lines.append("")
        lines.append(f"**Status:** {status_val}")
        lines.append(f"**Message:** {message}")
        lines.append("")

        details = check_data.get("details", {})
        if details:
            lines.append("**Details:**")
            lines.append("")
            for key, value in details.items():
                lines.append(f"- **{key}:** {value}")
            lines.append("")

    # Analysis
    lines.append("## Analysis")
    lines.append("")
    analysis = data.get("analysis", {})
    if analysis:
        for key, value in analysis.items():
            if key == "playbook":
                continue  # rendered in its own section below
            lines.append(f"- **{key}:** {value}")
        lines.append("")
    else:
        lines.append("No analysis data available.")
        lines.append("")

    # Troubleshooting Playbook
    playbook = analysis.get("playbook", []) if isinstance(analysis, dict) else []
    if playbook:
        lines.append("## Troubleshooting Playbook")
        lines.append("")
        for i, step in enumerate(playbook, 1):
            title = step.get("title", "")
            conf = step.get("confidence", "")
            suffix = f" _(confidence: {conf})_" if conf and conf != "info" else ""
            lines.append(f"### {i}. {title}{suffix}")
            lines.append("")
            for s in step.get("steps", []):
                lines.append(f"- {s}")
            evidence = step.get("evidence", [])
            if evidence:
                lines.append("")
                lines.append(f"  _Evidence: {'; '.join(evidence)}_")
            lines.append("")

    # Recommendations
    lines.append("## Recommendations")
    lines.append("")
    recs = data.get("recommendations", [])
    if recs:
        for i, rec in enumerate(recs, 1):
            lines.append(f"{i}. {rec}")
        lines.append("")
    else:
        lines.append("No recommendations at this time.")
        lines.append("")

    # System Info footer
    lines.append("---")
    lines.append("")
    lines.append("## System Information")
    lines.append("")
    lines.append(f"- **Hostname:** {data.get('hostname', 'N/A')}")
    lines.append(f"- **OS Version:** {data.get('os_version', 'N/A')}")
    lines.append(f"- **Report Generated:** {data.get('timestamp', 'N/A')}")
    lines.append("")

    return "\n".join(lines)


def save_markdown_report(
    report: DiagnosticReport,
    output_dir: str,
    sanitize: bool = True,
) -> str:
    """Write the Markdown report to *output_dir* and return the file path.

    The file is named ``vpn_diag_<ISO-timestamp>.md``.  The output
    directory is created if it does not already exist.
    """

    os.makedirs(output_dir, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"vpn_diag_{ts}.md"
    path = os.path.join(output_dir, filename)

    content = generate_markdown_report(report, sanitize=sanitize)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)

    return path
