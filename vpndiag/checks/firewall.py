"""Firewall analysis checks.

Inspects the macOS Application Firewall, pf packet filter, and
network/content-filter extensions that could block VPN traffic.
"""

from __future__ import annotations

import platform
import re
from typing import Any

from vpndiag.reporting.models import CheckResult, CheckStatus, make_check
from vpndiag.utils.commands import CommandResult, run_command

_IS_MACOS = platform.system() == "Darwin"

_SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

# VPN-related ports to look for in pf rules
_VPN_PORTS = {500, 4500, 51820, 443, 1194}


def _is_binary_missing(result: CommandResult) -> bool:
    """Return True if the command failed because the binary does not exist."""
    if result.returncode == 127:
        return True
    # Absolute-path binaries bypass the shutil.which check in run_command,
    # so subprocess.run raises OSError which is returned as returncode=-1.
    if result.returncode == -1 and "No such file or directory" in result.stderr:
        return True
    return False


# ---------------------------------------------------------------------------
# macOS Application Firewall
# ---------------------------------------------------------------------------


def check_macos_firewall() -> list[CheckResult]:
    """Check Application Firewall global state, stealth mode, and blocked apps."""
    results: list[CheckResult] = []

    # Global state
    try:
        res = run_command([_SOCKETFILTERFW, "--getglobalstate"], timeout=5)
        if _is_binary_missing(res):
            results.append(
                make_check(
                    "macos_firewall_state",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
            return results

        if res.returncode == 0 or res.stdout:
            output = res.stdout.strip()
            enabled = "enabled" in output.lower() and "disabled" not in output.lower()
            results.append(
                make_check(
                    "macos_firewall_state",
                    CheckStatus.PASS if enabled else CheckStatus.WARN,
                    f"Application Firewall is {'enabled' if enabled else 'disabled'}",
                    raw=output,
                )
            )
        else:
            results.append(
                make_check(
                    "macos_firewall_state",
                    CheckStatus.ERROR,
                    f"Failed to query firewall state: {res.stderr.strip()}",
                )
            )
    except Exception as exc:
        results.append(
            make_check("macos_firewall_state", CheckStatus.ERROR, str(exc))
        )

    # Stealth mode
    try:
        res = run_command([_SOCKETFILTERFW, "--getstealthmode"], timeout=5)
        if _is_binary_missing(res):
            results.append(
                make_check(
                    "macos_firewall_stealth",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
        elif res.returncode == 0 or res.stdout:
            output = res.stdout.strip()
            stealth_on = "enabled" in output.lower() and "disabled" not in output.lower()
            results.append(
                make_check(
                    "macos_firewall_stealth",
                    CheckStatus.WARN if stealth_on else CheckStatus.PASS,
                    f"Stealth mode is {'enabled (may affect VPN discovery)' if stealth_on else 'disabled'}",
                    raw=output,
                )
            )
        else:
            results.append(
                make_check(
                    "macos_firewall_stealth",
                    CheckStatus.ERROR,
                    f"Failed to query stealth mode: {res.stderr.strip()}",
                )
            )
    except Exception as exc:
        results.append(
            make_check("macos_firewall_stealth", CheckStatus.ERROR, str(exc))
        )

    # Blocked applications list
    try:
        res = run_command([_SOCKETFILTERFW, "--listapps"], timeout=5)
        if _is_binary_missing(res):
            results.append(
                make_check(
                    "macos_firewall_blocked_apps",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
        elif res.returncode == 0 or res.stdout:
            blocked: list[str] = []
            for line in res.stdout.splitlines():
                if "block" in line.lower() and "allow" not in line.lower():
                    blocked.append(line.strip())

            vpn_blocked = [
                app for app in blocked
                if any(kw in app.lower() for kw in ("vpn", "surfshark", "openvpn", "wireguard"))
            ]

            if vpn_blocked:
                results.append(
                    make_check(
                        "macos_firewall_blocked_apps",
                        CheckStatus.FAIL,
                        f"VPN-related apps are blocked by the firewall: {'; '.join(vpn_blocked)}",
                        blocked_vpn_apps=vpn_blocked,
                        all_blocked=blocked,
                    )
                )
            elif blocked:
                results.append(
                    make_check(
                        "macos_firewall_blocked_apps",
                        CheckStatus.PASS,
                        f"{len(blocked)} app(s) blocked, but none are VPN-related",
                        blocked=blocked,
                    )
                )
            else:
                results.append(
                    make_check(
                        "macos_firewall_blocked_apps",
                        CheckStatus.PASS,
                        "No applications are blocked by the firewall",
                    )
                )
        else:
            results.append(
                make_check(
                    "macos_firewall_blocked_apps",
                    CheckStatus.ERROR,
                    f"Failed to list blocked apps: {res.stderr.strip()}",
                )
            )
    except Exception as exc:
        results.append(
            make_check("macos_firewall_blocked_apps", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# pf (packet filter)
# ---------------------------------------------------------------------------


def check_pf_firewall() -> list[CheckResult]:
    """Check pf status and rules for anything blocking VPN ports.

    Requires elevated privileges. Returns a graceful SKIPPED result when
    sudo is not available.
    """
    results: list[CheckResult] = []

    # pf status
    try:
        info = run_command(["pfctl", "-s", "info"], timeout=5)
        if info.returncode == 127:
            results.append(
                make_check(
                    "pf_status",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
            return results

        # pfctl requires root; check for permission denied
        combined = info.stdout + info.stderr
        if "permission denied" in combined.lower() or "must be root" in combined.lower():
            results.append(
                make_check(
                    "pf_status",
                    CheckStatus.SKIPPED,
                    "Elevated privileges required to inspect pf (run with sudo for full results)",
                )
            )
        elif info.returncode == 0 or info.stdout:
            enabled = "enabled" in combined.lower() and "disabled" not in combined.lower()
            results.append(
                make_check(
                    "pf_status",
                    CheckStatus.PASS if not enabled else CheckStatus.WARN,
                    f"pf packet filter is {'enabled' if enabled else 'disabled'}",
                    raw_snippet=combined[:300],
                )
            )
        else:
            results.append(
                make_check(
                    "pf_status",
                    CheckStatus.SKIPPED,
                    f"Could not query pf status: {info.stderr.strip()[:200]}",
                )
            )
    except Exception as exc:
        results.append(
            make_check("pf_status", CheckStatus.ERROR, str(exc))
        )

    # pf rules
    try:
        rules = run_command(["pfctl", "-s", "rules"], timeout=5)
        if rules.returncode == 127:
            # Already handled pf_status above; no need to duplicate SKIPPED.
            return results

        combined = rules.stdout + rules.stderr

        if "permission denied" in combined.lower() or "must be root" in combined.lower():
            results.append(
                make_check(
                    "pf_rules",
                    CheckStatus.SKIPPED,
                    "Elevated privileges required to read pf rules",
                )
            )
        elif rules.returncode == 0 or rules.stdout:
            rule_lines = [
                line.strip() for line in rules.stdout.splitlines() if line.strip()
            ]
            vpn_blocking: list[str] = []
            for line in rule_lines:
                if "block" not in line.lower():
                    continue
                for port in _VPN_PORTS:
                    if str(port) in line:
                        vpn_blocking.append(line)
                        break

            if vpn_blocking:
                results.append(
                    make_check(
                        "pf_rules",
                        CheckStatus.FAIL,
                        f"pf rules blocking VPN ports detected ({len(vpn_blocking)} rule(s))",
                        blocking_rules=vpn_blocking,
                        total_rules=len(rule_lines),
                    )
                )
            else:
                results.append(
                    make_check(
                        "pf_rules",
                        CheckStatus.PASS,
                        f"No pf rules blocking VPN ports ({len(rule_lines)} rule(s) total)",
                        total_rules=len(rule_lines),
                    )
                )
        else:
            results.append(
                make_check(
                    "pf_rules",
                    CheckStatus.SKIPPED,
                    f"Could not read pf rules: {rules.stderr.strip()[:200]}",
                )
            )
    except Exception as exc:
        results.append(
            make_check("pf_rules", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# Network filters / content filters
# ---------------------------------------------------------------------------

_FILTER_KEYWORDS = [
    "NEFilterManager",
    "NEDNSProxy",
    "content_filter",
    "dns_proxy",
    "network_extension",
]


def check_network_filters() -> list[CheckResult]:
    """Detect content filters and network extensions that filter traffic."""
    results: list[CheckResult] = []

    try:
        ext = run_command(["systemextensionsctl", "list"], timeout=5)
        if ext.returncode == 127:
            results.append(
                make_check(
                    "network_filters",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
            return results

        output = ext.stdout + ext.stderr
        found_filters: list[str] = []
        for keyword in _FILTER_KEYWORDS:
            if keyword.lower() in output.lower():
                found_filters.append(keyword)

        if found_filters:
            results.append(
                make_check(
                    "network_filters",
                    CheckStatus.WARN,
                    f"Active network/content filters detected: {', '.join(found_filters)}",
                    filters=found_filters,
                )
            )
        else:
            results.append(
                make_check(
                    "network_filters",
                    CheckStatus.PASS,
                    "No active content filters or DNS proxy extensions detected",
                )
            )

        # Additionally, check for NEFilterManager via launchctl on macOS
        if _IS_MACOS:
            lctl = run_command(["launchctl", "list"], timeout=5)
            if lctl.returncode == 0:
                ne_services: list[str] = []
                for line in lctl.stdout.splitlines():
                    lower_line = line.lower()
                    if "nefilter" in lower_line or "nednsproxy" in lower_line:
                        ne_services.append(line.strip())

                if ne_services:
                    results.append(
                        make_check(
                            "network_filters_launchctl",
                            CheckStatus.WARN,
                            f"NEFilter/NEDNSProxy services found in launchctl ({len(ne_services)})",
                            services=ne_services,
                        )
                    )
    except Exception as exc:
        results.append(
            make_check("network_filters", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def run_all_firewall_checks() -> list[CheckResult]:
    """Run every firewall analysis check and return combined results."""
    results: list[CheckResult] = []
    results.extend(check_macos_firewall())
    results.extend(check_pf_firewall())
    results.extend(check_network_filters())
    return results
