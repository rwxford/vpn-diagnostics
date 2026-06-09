"""Endpoint protection detection checks.

Detects SentinelOne, other endpoint agents, and macOS network/content-filter
system extensions that could interfere with VPN traffic.
"""

from __future__ import annotations

import os
import platform
import re
from typing import Any

from vpndiag.reporting.models import CheckResult, CheckStatus, make_check
from vpndiag.utils.commands import CommandResult, run_command

_IS_MACOS = platform.system() == "Darwin"

# ---------------------------------------------------------------------------
# SentinelOne detection
# ---------------------------------------------------------------------------

_S1_PROCESS_NAMES = ["SentinelAgent", "sentinelone", "com.sentinelone"]

_S1_INSTALL_PATHS = [
    "/Library/Sentinel/",
    "/Applications/SentinelOne/",
]

_S1_NETWORK_EXT = "com.sentinelone.sentineld-shell.network-extension"


def check_sentinelone() -> list[CheckResult]:
    """Detect SentinelOne agent presence, version, and system extensions."""
    results: list[CheckResult] = []

    # Process detection
    try:
        ps = run_command(["ps", "aux"], timeout=5)
        s1_running = False
        matched_proc: str | None = None
        if ps.returncode == 0:
            lower_out = ps.stdout.lower()
            for name in _S1_PROCESS_NAMES:
                if name.lower() in lower_out:
                    s1_running = True
                    matched_proc = name
                    break

        if s1_running:
            results.append(
                make_check(
                    "sentinelone_process",
                    CheckStatus.PASS,
                    f"SentinelOne process detected ({matched_proc})",
                    process=matched_proc,
                )
            )
        else:
            results.append(
                make_check(
                    "sentinelone_process",
                    CheckStatus.WARN,
                    "No SentinelOne process found running",
                )
            )
    except Exception as exc:
        results.append(
            make_check("sentinelone_process", CheckStatus.ERROR, str(exc))
        )

    # Installation path detection
    try:
        found_path: str | None = None
        for path in _S1_INSTALL_PATHS:
            if os.path.isdir(path):
                found_path = path
                break

        if found_path:
            results.append(
                make_check(
                    "sentinelone_installed",
                    CheckStatus.PASS,
                    f"SentinelOne installation found at {found_path}",
                    path=found_path,
                )
            )

            # Attempt version detection from the agent directory
            version = _detect_s1_version(found_path)
            if version:
                results.append(
                    make_check(
                        "sentinelone_version",
                        CheckStatus.PASS,
                        f"SentinelOne version: {version}",
                        version=version,
                    )
                )
        else:
            results.append(
                make_check(
                    "sentinelone_installed",
                    CheckStatus.WARN,
                    "SentinelOne installation not found in standard locations",
                    searched=_S1_INSTALL_PATHS,
                )
            )
    except Exception as exc:
        results.append(
            make_check("sentinelone_installed", CheckStatus.ERROR, str(exc))
        )

    # System extensions (macOS only)
    try:
        ext_result = run_command(["systemextensionsctl", "list"], timeout=5)
        if ext_result.returncode == 127:
            results.append(
                make_check(
                    "sentinelone_extensions",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
        elif ext_result.returncode == 0 or ext_result.stdout:
            output = ext_result.stdout + ext_result.stderr
            has_s1_ext = "com.sentinelone" in output.lower()
            has_net_ext = _S1_NETWORK_EXT.lower() in output.lower()

            if has_net_ext:
                results.append(
                    make_check(
                        "sentinelone_network_extension",
                        CheckStatus.WARN,
                        "SentinelOne network extension is active; may interfere with VPN",
                        extension=_S1_NETWORK_EXT,
                    )
                )
            elif has_s1_ext:
                results.append(
                    make_check(
                        "sentinelone_network_extension",
                        CheckStatus.PASS,
                        "SentinelOne extensions present but network extension not detected",
                    )
                )
            else:
                results.append(
                    make_check(
                        "sentinelone_network_extension",
                        CheckStatus.PASS,
                        "No SentinelOne system extensions found",
                    )
                )
        else:
            results.append(
                make_check(
                    "sentinelone_extensions",
                    CheckStatus.ERROR,
                    f"systemextensionsctl failed: {ext_result.stderr.strip()}",
                )
            )
    except Exception as exc:
        results.append(
            make_check("sentinelone_extensions", CheckStatus.ERROR, str(exc))
        )

    return results


def _detect_s1_version(base_path: str) -> str | None:
    """Try to read SentinelOne version from the installation directory."""
    # SentinelOne stores version info in various plist / receipt files.
    plist_path = os.path.join(
        base_path, "sentinel-agent", "com.sentinelone.sentinel-agent.plist"
    )
    if os.path.isfile(plist_path):
        try:
            with open(plist_path) as fh:
                content = fh.read()
            match = re.search(
                r"<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>",
                content,
            )
            if match:
                return match.group(1)
        except OSError:
            pass

    # Fallback: try sentinelctl if available
    ctl = run_command(["sentinelctl", "version"], timeout=5)
    if ctl.returncode == 0:
        return ctl.stdout.strip().split("\n")[0]

    return None


# ---------------------------------------------------------------------------
# Network / content-filter extensions (macOS)
# ---------------------------------------------------------------------------

_KNOWN_NETWORK_EXT_PREFIXES = [
    "com.sentinelone",
    "com.crowdstrike",
    "com.cisco",
    "com.paloaltonetworks",
    "com.zscaler",
    "com.cloudflare",
]


def check_network_extensions() -> list[CheckResult]:
    """List active network/content-filter system extensions on macOS."""
    results: list[CheckResult] = []

    try:
        ext = run_command(["systemextensionsctl", "list"], timeout=5)
        if ext.returncode == 127:
            results.append(
                make_check(
                    "network_extensions",
                    CheckStatus.SKIPPED,
                    "macOS required",
                )
            )
            return results

        output = ext.stdout + ext.stderr
        if not output.strip():
            results.append(
                make_check(
                    "network_extensions",
                    CheckStatus.WARN,
                    "systemextensionsctl returned no output",
                )
            )
            return results

        # Parse extensions: lines typically look like
        # --- com.apple.system_extension.network_extension
        # enabled  active  teamID  bundleID (version)  name  [state]
        extensions: list[dict[str, str]] = []
        vpn_affecting: list[str] = []

        for line in output.splitlines():
            line_stripped = line.strip()
            # Skip headers and category lines
            if not line_stripped or line_stripped.startswith("---") or line_stripped.startswith("#"):
                continue
            # Look for known vendor bundle identifiers
            for prefix in _KNOWN_NETWORK_EXT_PREFIXES:
                if prefix in line_stripped.lower():
                    extensions.append({"line": line_stripped, "vendor": prefix})
                    vpn_affecting.append(prefix)

            # Catch generic network extensions from other vendors
            if "network_extension" in line_stripped.lower() or "content_filter" in line_stripped.lower():
                if not any(p in line_stripped.lower() for p in _KNOWN_NETWORK_EXT_PREFIXES):
                    extensions.append({"line": line_stripped, "vendor": "unknown"})

        if vpn_affecting:
            results.append(
                make_check(
                    "network_extensions",
                    CheckStatus.WARN,
                    f"Found {len(vpn_affecting)} network extension(s) that could affect VPN: "
                    + ", ".join(sorted(set(vpn_affecting))),
                    extensions=extensions,
                )
            )
        elif extensions:
            results.append(
                make_check(
                    "network_extensions",
                    CheckStatus.PASS,
                    f"Found {len(extensions)} network extension(s), none from known VPN-interfering vendors",
                    extensions=extensions,
                )
            )
        else:
            results.append(
                make_check(
                    "network_extensions",
                    CheckStatus.PASS,
                    "No network/content-filter system extensions detected",
                )
            )
    except Exception as exc:
        results.append(
            make_check("network_extensions", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# Broad endpoint protection process scan
# ---------------------------------------------------------------------------

_ENDPOINT_PROCESS_MAP: dict[str, list[str]] = {
    "SentinelOne": ["SentinelAgent", "sentinelone"],
    "CrowdStrike": ["falcon-sensor", "falconctl", "CSFalconService"],
    "Carbon Black": ["cbagentd", "cbdaemon", "CbDefense"],
    "Sophos": ["SophosScanD", "SophosAntiVirus", "sophosd"],
    "Jamf": ["jamf", "JamfDaemon", "JamfManagementService"],
    "Microsoft Defender": ["wdavdaemon", "Microsoft Defender"],
    "Symantec": ["SymantecSecurity", "symantec"],
    "McAfee": ["masvc", "McAfee"],
    "Trend Micro": ["iCoreService", "TrendMicro"],
}


def check_endpoint_processes() -> list[CheckResult]:
    """Scan for known endpoint protection processes."""
    results: list[CheckResult] = []

    try:
        ps = run_command(["ps", "aux"], timeout=5)
        if ps.returncode != 0:
            results.append(
                make_check(
                    "endpoint_processes",
                    CheckStatus.ERROR,
                    f"ps command failed: {ps.stderr.strip()}",
                )
            )
            return results

        lower_out = ps.stdout.lower()
        detected: dict[str, list[str]] = {}

        for vendor, names in _ENDPOINT_PROCESS_MAP.items():
            for name in names:
                if name.lower() in lower_out:
                    detected.setdefault(vendor, []).append(name)

        if detected:
            vendor_list = ", ".join(sorted(detected.keys()))
            results.append(
                make_check(
                    "endpoint_processes",
                    CheckStatus.WARN,
                    f"Endpoint protection processes detected: {vendor_list}",
                    detected=detected,
                )
            )
        else:
            results.append(
                make_check(
                    "endpoint_processes",
                    CheckStatus.PASS,
                    "No known endpoint protection processes detected",
                )
            )
    except Exception as exc:
        results.append(
            make_check("endpoint_processes", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def run_all_endpoint_checks() -> list[CheckResult]:
    """Run every endpoint protection check and return combined results."""
    results: list[CheckResult] = []
    results.extend(check_sentinelone())
    results.extend(check_network_extensions())
    results.extend(check_endpoint_processes())
    return results
