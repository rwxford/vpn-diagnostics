# vpn-diagnostics

A macOS VPN connectivity diagnostics tool written in Python. Stdlib only, no third-party dependencies.

## Structure

```
vpndiag/
├── __init__.py              # Package init (v1.0.0)
├── utils/
│   ├── commands.py          # Safe subprocess wrappers
│   └── privacy.py           # IP/MAC/SSID redaction and report sanitization
└── reporting/
    ├── models.py            # CheckStatus, CheckResult, DiagnosticReport dataclasses
    ├── json_report.py       # JSON report generation
    └── markdown_report.py   # Markdown report generation with status icons
```

## Quick Start

```python
from vpndiag.utils.commands import run_command
from vpndiag.reporting.models import CheckStatus, DiagnosticReport, make_check
from vpndiag.reporting.json_report import generate_json_report
from vpndiag.reporting.markdown_report import generate_markdown_report

report = DiagnosticReport(
    timestamp="2025-01-01T00:00:00Z",
    hostname="my-mac",
    os_version="macOS 14.5",
    checks=[
        make_check("DNS Resolution", CheckStatus.PASS, "Resolved in 12ms"),
        make_check("VPN Tunnel", CheckStatus.FAIL, "Tunnel interface not found"),
    ],
    analysis={"interference": "none"},
    recommendations=["Restart VPN client"],
)

print(generate_json_report(report))
print(generate_markdown_report(report))
```

## Features

- **Safe command execution**: `run_command` never raises; errors are returned in `CommandResult`
- **Privacy redaction**: Redacts IPs, MACs, SSIDs in reports automatically
- **Dual output**: JSON and Markdown reports with status icons
- **Zero dependencies**: Python stdlib only

## License

MIT
