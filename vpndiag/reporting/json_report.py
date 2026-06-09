"""JSON report generation and persistence."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from vpndiag.reporting.models import DiagnosticReport
from vpndiag.utils.privacy import sanitize_report


def generate_json_report(
    report: DiagnosticReport,
    sanitize: bool = True,
) -> str:
    """Render *report* as pretty-printed JSON.

    Parameters
    ----------
    report:
        The diagnostic report to serialise.
    sanitize:
        When ``True`` (the default), sensitive fields are redacted
        before serialisation.
    """

    data = report.to_dict()
    if sanitize:
        data = sanitize_report(data)
    return json.dumps(data, indent=2, sort_keys=False)


def save_json_report(
    report: DiagnosticReport,
    output_dir: str,
    sanitize: bool = True,
) -> str:
    """Write the JSON report to *output_dir* and return the file path.

    The file is named ``vpn_diag_<ISO-timestamp>.json``.  The output
    directory is created if it does not already exist.
    """

    os.makedirs(output_dir, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"vpn_diag_{ts}.json"
    path = os.path.join(output_dir, filename)

    content = generate_json_report(report, sanitize=sanitize)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.write("\n")

    return path
