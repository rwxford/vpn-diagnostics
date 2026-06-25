# UX Improvement Plan: vpndiag

## Problem

The current output dumps 26 check results sequentially as flat Markdown or
JSON. On a real run, this is 200+ lines to scroll through. Users need to
quickly answer: "What's wrong and what do I do about it?" without reading
everything.

## Design Principles

1. **Summary first, details on demand.** Lead with the verdict, not the evidence.
2. **Color and symbols over text.** A red X communicates faster than a sentence.
3. **Two audiences, two outputs.** The user in the terminal wants speed. The IT
   team receiving a report wants evidence.

## Architecture

```
vpndiag/
├── ui/
│   ├── __init__.py
│   ├── terminal.py      # Rich terminal output (colors, tables, spinners)
│   ├── dashboard.py     # Post-run summary dashboard
│   └── html_report.py   # Self-contained HTML report with interactive sections
```

No new dependencies for the core tool. `rich` is optional; the UI degrades
gracefully to plain text if `rich` is not installed.

## Phase 1: Terminal UX (Running It)

### 1a. Live Progress Display

Replace the current `[RUN] network checks ...` lines with a compact
progress display:

```
VPN Diagnostics v1.0.0

  Network     ✅ 4 pass  ⚠️ 1 warn  ⏭️ 0 skip     1.2s
  VPN         ❌ 0 pass  ⚠️ 2 warn  ❌ 3 fail      0.8s
  Endpoint    ⚠️ 1 pass  ⚠️ 1 warn  ⏭️ 2 skip      0.3s
  Firewall    ⏭️ 0 pass  0 warn  ⏭️ 3 skip          0.1s
```

Each line appears as its category completes. Use `rich` spinners while
running if available; fall back to `...` if not.

### 1b. Verdict Banner

After all checks, print a single high-visibility verdict:

```
┌─────────────────────────────────────────────────┐
│  ❌  VPN BLOCKED — HIGH confidence              │
│  Cause: SentinelOne network extension           │
│  Action: See recommendations below              │
└─────────────────────────────────────────────────┘
```

Or for clean runs:

```
┌─────────────────────────────────────────────────┐
│  ✅  NO ISSUES DETECTED                         │
│  All VPN ports reachable, no interference found  │
└─────────────────────────────────────────────────┘
```

### 1c. Failures-Only Default

By default, only show checks that FAILED or WARNED. Add flags to control:

```
vpndiag                    # Summary + failures/warnings only
vpndiag --all              # Show all checks including passes
vpndiag --detail <name>    # Expand a specific check's full details
vpndiag --quiet            # Verdict banner only, no check list
```

### 1d. Recommendations as Action Items

Print recommendations as numbered action items with context, not a
bulleted list buried at the bottom:

```
Recommended Actions:

  1. REQUEST IT POLICY CHANGE
     Ask IT to whitelist SurfShark in SentinelOne network extension.
     Evidence: SentinelOne network extension active, VPN ports 500/4500
     blocked, internet otherwise functional.

  2. IMMEDIATE WORKAROUND
     Connect VPN via phone hotspot, then switch to public WiFi.
     Run: vpndiag --workaround   for step-by-step instructions.
```

## Phase 2: HTML Report (Reading Results)

### 2a. Self-Contained HTML File

Generate a single `.html` file (no external dependencies) with embedded
CSS and JS. Designed for attaching to IT tickets or emailing.

```
vpndiag --format html --output ./reports
```

### 2b. Report Layout

```
┌──────────────────────────────────────────────────┐
│  VPN Diagnostics Report        2024-01-15 14:32  │
├──────────────────────────────────────────────────┤
│                                                  │
│  VERDICT: VPN BLOCKED (HIGH confidence)          │
│  Likely cause: SentinelOne network extension     │
│                                                  │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐         │
│  │ 8 PASS   │ │ 3 FAIL   │ │ 5 SKIP   │         │
│  └──────────┘ └──────────┘ └──────────┘         │
│                                                  │
│  ▶ Network Checks (4 pass, 1 warn)    [expand]  │
│  ▼ VPN Checks (0 pass, 3 fail)        [collapse]│
│    ├ ❌ vpn_port_udp_500    Blocked              │
│    ├ ❌ vpn_port_udp_4500   Blocked              │
│    └ ❌ vpn_port_udp_51820  Blocked              │
│  ▶ Endpoint Checks (1 warn, 2 skip)   [expand]  │
│  ▶ Firewall Checks (3 skip)           [expand]   │
│                                                  │
│  RECOMMENDED ACTIONS                             │
│  1. Request IT to whitelist SurfShark ...         │
│  2. Workaround: hotspot switch method ...         │
│                                                  │
│  SYSTEM INFO                                     │
│  Hostname: ******   OS: macOS 14.2               │
└──────────────────────────────────────────────────┘
```

Key features:
- Collapsible sections (JS toggle, no framework needed)
- Failed checks expanded by default, passing checks collapsed
- Color-coded status badges
- Copy-to-clipboard button for the verdict summary
- Print-friendly CSS (for PDF export via browser)
- Dark/light mode support via `prefers-color-scheme`

### 2c. Comparison Mode

When two report files exist in the same directory, offer a diff view:

```
vpndiag --compare reports/report-1.json reports/report-2.json --format html
```

Shows side-by-side what changed between runs (e.g., before/after hotspot
workaround), highlighting checks that flipped status.

## Phase 3: Quality-of-Life

### 3a. `--watch` Mode

Re-run diagnostics every N seconds and update the terminal display in place:

```
vpndiag --watch 30    # Re-run every 30 seconds
```

Useful while actively troubleshooting: connect VPN, watch the dashboard
update in real time.

### 3b. Clipboard/Share Support

```
vpndiag --copy        # Copy verdict summary to clipboard (pbcopy on macOS)
vpndiag --share       # Generate a shareable text block for Slack/Teams
```

## Implementation Priority

| Phase | Effort | Impact | Dependency |
|-------|--------|--------|------------|
| 1a. Live progress     | Small  | High | None (stdlib fallback) |
| 1b. Verdict banner    | Small  | High | None |
| 1c. Failures-only     | Small  | High | None |
| 1d. Action items      | Small  | Medium | 1b |
| 2a. HTML report       | Medium | High | None |
| 2b. Collapsible sections | Medium | High | 2a |
| 2c. Comparison mode   | Medium | Medium | 2a |
| 3a. Watch mode        | Small  | Medium | 1a |
| 3b. Clipboard/share   | Small  | Low | 1b |

Recommend building Phase 1 (all parts) first since it improves every
single run immediately with no new dependencies.
