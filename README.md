# vpn-diagnostics

A macOS VPN connectivity diagnostics tool (`vpndiag`) written in Python. Its
primary job is to figure out **when SentinelOne (or other endpoint protection)
is blocking the VPN tunnel on a public network** — hotels, airports, planes —
and to hand you (and IT) concrete troubleshooting steps.

The core tool runs on the Python standard library alone, so it works on a stock
macOS Python. Third-party dependencies are permitted; optional extras add a
nicer interface (see [Interface](#interface)).

## What it does

- **Network checks** — WiFi SSID/type, DNS resolution, captive-portal
  detection, gateway reachability, DNS interception/encryption.
- **VPN checks** — Surfshark client detection, VPN port reachability
  (IKEv2/IPSec/WireGuard/OpenVPN), active `utun` tunnel detection.
- **Endpoint checks** — SentinelOne agent/version/**network-extension**
  detection, plus a broad EDR-vendor scan (CrowdStrike, Sophos, Defender, …).
- **Firewall checks** — Application Firewall state/stealth/blocked apps, `pf`
  rules, and network/content-filter system extensions.
- **Interference analysis** — correlates the above into a verdict with a
  confidence level (e.g. *HIGH — SentinelOne Network Extension*).
- **Troubleshooting playbook** — an ordered, evidence-backed set of steps
  (clear captive portal → SentinelOne verdict → hotspot workaround → protocol
  fallback → DNS/firewall fixes → IT escalation).
- **Reports** — terminal (summary-first), JSON, Markdown, and self-contained
  HTML, all with sensitive-data redaction.

## Structure

```
vpndiag/
├── cli.py                    # argparse entry point + orchestration
├── checks/
│   ├── network.py            # WiFi, connectivity, DNS, captive portal
│   ├── vpn.py                # client, port reachability, tunnels
│   ├── endpoint.py           # SentinelOne + EDR detection
│   └── firewall.py           # Application Firewall, pf, filters
├── analysis/
│   └── correlator.py         # signal extraction + interference verdict
├── workarounds/
│   ├── hotspot_switch.py     # phone-hotspot workaround guide
│   └── troubleshooting.py    # structured, evidence-backed playbook
├── reporting/
│   ├── models.py             # CheckStatus, CheckResult, DiagnosticReport
│   ├── json_report.py        # JSON report
│   └── markdown_report.py    # Markdown report (+ playbook section)
├── ui/
│   ├── terminal.py           # summary-first terminal output
│   └── html_report.py        # self-contained HTML report
└── utils/
    ├── commands.py           # safe subprocess wrappers
    └── privacy.py            # IP/MAC/SSID redaction
```

## Usage

```
vpndiag                       # full suite, summary-first terminal output
vpndiag --check endpoint      # only endpoint-protection checks
vpndiag --all                 # show all checks, not just failures/warnings
vpndiag --workaround          # print the hotspot workaround guide
vpndiag --format markdown     # emit a Markdown report to stdout
vpndiag --format json --output ./report   # write a JSON report (IT bundle)
vpndiag --format html --output ./report   # write a self-contained HTML report
```

Exit codes: `0` no issues, `1` issues detected, `2` an error occurred.

## Interface

The default terminal output is summary-first: a colour-coded verdict banner,
failures/warnings only (use `--all` for everything), and the numbered
troubleshooting playbook. For a richer, shareable view use `--format html`,
which writes a single self-contained file suitable for an IT ticket. Installing
the optional extra enables enhanced terminal styling:

```
pip install -e ".[enhanced]"   # adds rich
pip install -e ".[dev]"        # adds pytest
```

## Development

```
pip install -e ".[dev]"
pytest
```

## License

MIT
