# Product Requirements Document: VPN Connectivity Diagnostics Tool

## 1. Overview

**Product Name:** `vpndiag` — VPN Connectivity Diagnostics Tool for macOS

**Problem Statement:**
When connecting to public WiFi networks on macOS, SurfShark VPN frequently
fails to establish a tunnel. The hypothesis is that SentinelOne endpoint
protection software is blocking the VPN tunnel establishment. A known
workaround exists: connect VPN via phone hotspot first, then switch back to
public WiFi, which preserves the existing tunnel. There is no tooling to
systematically diagnose, document, or automate resolution of this issue.

**Goal:**
Build a macOS command-line diagnostic tool that:
1. Identifies the root cause of VPN connection failures on public WiFi.
2. Detects interference from SentinelOne or other endpoint protection.
3. Generates structured reports for IT teams.
4. Suggests and optionally automates known workarounds.

## 2. User Personas

| Persona | Description | Needs |
|---------|-------------|-------|
| **End User** (primary) | Employee with MacBook on public WiFi needing VPN | Diagnose why VPN fails; get connected quickly |
| **IT Admin** (secondary) | IT team member receiving diagnostic reports | Structured evidence to adjust SentinelOne policies |

## 3. Functional Requirements

### 3.1 Network Environment Assessment (P0)
- Detect current WiFi network (SSID, security type, signal strength).
- Identify network type (public/private/hotspot).
- Test basic connectivity: DNS resolution, gateway reachability, internet access.
- Detect captive portals.

### 3.2 VPN Readiness Checks (P0)
- Verify VPN client (SurfShark) is installed and running.
- Test reachability of common VPN endpoints (IKEv2, OpenVPN, WireGuard ports).
- Test UDP/500, UDP/4500 (IKEv2/IPSec), UDP/51820 (WireGuard),
  TCP/443 and UDP/1194 (OpenVPN).
- Detect whether VPN protocols are being blocked or filtered.

### 3.3 Endpoint Protection Detection (P0)
- Detect SentinelOne agent presence, version, and status.
- Detect SentinelOne network extensions and kernel extensions.
- Identify active firewall rules (Application Firewall, pf).
- Detect network filter / content filter system extensions.
- Check for DNS interception or modification.

### 3.4 Interference Analysis (P0)
- Compare network behavior with and without SentinelOne network extensions active.
- Correlate VPN failure patterns with SentinelOne process activity.
- Check if SentinelOne is injecting firewall rules that block VPN ports.
- Detect packet filtering on VPN-related traffic.

### 3.5 Report Generation (P0)
- Generate a structured JSON report with all diagnostic findings.
- Generate a human-readable Markdown report suitable for IT tickets.
- Include timestamps, network details, test results, and recommendations.
- Sanitize sensitive data (partial IP redaction, no credentials).

### 3.6 Workaround Engine (P1)
- Suggest the hotspot-switch workaround with step-by-step instructions.
- Detect if workaround conditions are met (phone hotspot available).
- Log workaround attempts and outcomes.

### 3.7 Continuous Monitoring Mode (P2)
- Watch for network changes and re-run diagnostics automatically.
- Log VPN connection attempts and failures over time.
- Build a history of network/VPN events for pattern analysis.

## 4. Non-Functional Requirements

- **Platform:** macOS 13+ (Ventura and later).
- **Language:** Python 3.10+ (widely available on macOS, good subprocess/system integration).
- **Privileges:** Run unprivileged by default; request sudo only for specific deep checks.
- **Dependencies:** Minimal; use stdlib where possible, allow optional extras.
- **Output:** JSON (machine-readable) and Markdown (human-readable).
- **Privacy:** Never log credentials, tokens, or full public IPs.
- **Performance:** Full diagnostic suite completes in under 60 seconds.

## 5. Technical Architecture

```
vpndiag/
├── cli.py              # CLI entry point (argparse)
├── checks/
│   ├── __init__.py
│   ├── network.py      # WiFi, connectivity, DNS, captive portal checks
│   ├── vpn.py          # VPN client detection, port reachability
│   ├── endpoint.py     # SentinelOne and endpoint protection detection
│   └── firewall.py     # Firewall rules, packet filter analysis
├── analysis/
│   ├── __init__.py
│   └── correlator.py   # Cross-check results, identify interference patterns
├── reporting/
│   ├── __init__.py
│   ├── models.py       # Data models for diagnostic results
│   ├── json_report.py  # JSON report generator
│   └── markdown_report.py # Markdown report generator
├── workarounds/
│   ├── __init__.py
│   └── hotspot_switch.py  # Hotspot workaround guidance
└── utils/
    ├── __init__.py
    ├── commands.py     # Safe subprocess wrappers
    └── privacy.py      # Data sanitization utilities
```

## 6. CLI Interface

```
vpndiag                     # Run full diagnostic suite
vpndiag --check network     # Run only network checks
vpndiag --check vpn         # Run only VPN checks
vpndiag --check endpoint    # Run only endpoint protection checks
vpndiag --check firewall    # Run only firewall checks
vpndiag --format json       # Output JSON report
vpndiag --format markdown   # Output Markdown report (default)
vpndiag --format both       # Output both formats
vpndiag --output ./report   # Write reports to directory
vpndiag --verbose           # Include detailed debug output
vpndiag --workaround        # Show workaround suggestions
vpndiag --monitor           # Continuous monitoring mode (P2)
```

## 7. Success Criteria

1. Tool correctly identifies when SentinelOne network extensions are blocking VPN ports.
2. Tool distinguishes between network-level blocks and endpoint protection interference.
3. Generated reports contain sufficient detail for IT to reproduce and investigate.
4. Full diagnostic completes in under 60 seconds on typical hardware.
5. Tool runs without sudo for basic checks (elevated checks clearly marked).

## 8. Risks and Mitigations

| Risk | Mitigation |
|------|------------|
| SentinelOne APIs are undocumented | Use process/extension detection rather than API calls |
| macOS sandboxing limits inspection | Document which checks require elevated privileges |
| VPN provider endpoints change | Make endpoint lists configurable |
| False positives in interference detection | Require multiple corroborating signals before concluding interference |

## 9. Out of Scope (v1)

- Windows/Linux support.
- GUI application.
- Automatic SentinelOne policy modification.
- VPN client control (starting/stopping SurfShark programmatically).
- Network packet capture (would require root and special entitlements).
