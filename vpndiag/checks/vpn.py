"""VPN readiness diagnostic checks.

Detects VPN clients, tests port reachability, finds active VPN interfaces,
and scans for VPN-related processes.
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
# SurfShark VPN client detection
# ---------------------------------------------------------------------------

_SURFSHARK_MACOS_PATHS = [
    "/Applications/Surfshark.app",
    os.path.expanduser("~/Applications/Surfshark.app"),
]

_SURFSHARK_PROCESS_NAMES = [
    "surfshark",
    "Surfshark",
    "SurfsharkVPN",
]


def check_vpn_client() -> list[CheckResult]:
    """Detect whether SurfShark VPN is installed and running."""
    results: list[CheckResult] = []

    # Installation check
    try:
        installed = False
        install_path: str | None = None

        for path in _SURFSHARK_MACOS_PATHS:
            if os.path.exists(path):
                installed = True
                install_path = path
                break

        if installed:
            results.append(
                make_check(
                    "vpn_client_installed",
                    CheckStatus.PASS,
                    f"SurfShark VPN is installed at {install_path}",
                    path=install_path,
                )
            )
        else:
            results.append(
                make_check(
                    "vpn_client_installed",
                    CheckStatus.WARN,
                    "SurfShark VPN application not found in standard locations",
                    searched=_SURFSHARK_MACOS_PATHS,
                )
            )
    except Exception as exc:
        results.append(
            make_check("vpn_client_installed", CheckStatus.ERROR, str(exc))
        )

    # Running check
    try:
        running = False
        matched_process: str | None = None
        ps = run_command(["ps", "aux"], timeout=5)
        if ps.returncode == 0:
            lower_out = ps.stdout.lower()
            for name in _SURFSHARK_PROCESS_NAMES:
                if name.lower() in lower_out:
                    running = True
                    matched_process = name
                    break

        if running:
            results.append(
                make_check(
                    "vpn_client_running",
                    CheckStatus.PASS,
                    f"SurfShark process detected ({matched_process})",
                    process=matched_process,
                )
            )
        else:
            results.append(
                make_check(
                    "vpn_client_running",
                    CheckStatus.WARN,
                    "No SurfShark process found running",
                )
            )
    except Exception as exc:
        results.append(
            make_check("vpn_client_running", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# VPN port reachability
# ---------------------------------------------------------------------------

_VPN_PORTS: list[dict[str, Any]] = [
    {"port": 500, "proto": "udp", "label": "IKEv2"},
    {"port": 4500, "proto": "udp", "label": "IPSec NAT-T"},
    {"port": 51820, "proto": "udp", "label": "WireGuard"},
    {"port": 443, "proto": "tcp", "label": "OpenVPN/SSL"},
    {"port": 1194, "proto": "udp", "label": "OpenVPN"},
]

_PORT_TEST_HOST = "1.1.1.1"


def check_vpn_ports() -> list[CheckResult]:
    """Test reachability of VPN-critical ports against a known public host."""
    results: list[CheckResult] = []

    for entry in _VPN_PORTS:
        port = entry["port"]
        proto = entry["proto"]
        label = entry["label"]
        check_name = f"vpn_port_{proto}_{port}"

        try:
            if proto == "tcp":
                cmd = ["nc", "-z", "-w3", _PORT_TEST_HOST, str(port)]
            else:
                cmd = ["nc", "-z", "-u", "-w3", _PORT_TEST_HOST, str(port)]

            nc = run_command(cmd, timeout=10)

            if nc.returncode == 127:
                results.append(
                    make_check(
                        check_name,
                        CheckStatus.SKIPPED,
                        "nc (netcat) not available",
                        port=port,
                        proto=proto,
                        label=label,
                    )
                )
                continue

            if nc.returncode == 0:
                results.append(
                    make_check(
                        check_name,
                        CheckStatus.PASS,
                        f"{label} port {proto.upper()}/{port} is reachable",
                        host=_PORT_TEST_HOST,
                        port=port,
                        proto=proto,
                        label=label,
                    )
                )
            else:
                results.append(
                    make_check(
                        check_name,
                        CheckStatus.FAIL,
                        f"{label} port {proto.upper()}/{port} is NOT reachable",
                        host=_PORT_TEST_HOST,
                        port=port,
                        proto=proto,
                        label=label,
                        stderr=nc.stderr.strip(),
                    )
                )
        except Exception as exc:
            results.append(
                make_check(check_name, CheckStatus.ERROR, str(exc))
            )

    return results


# ---------------------------------------------------------------------------
# VPN interfaces
# ---------------------------------------------------------------------------


def check_vpn_interfaces() -> list[CheckResult]:
    """Check for utun/tun interfaces that indicate active VPN tunnels."""
    results: list[CheckResult] = []

    try:
        if _IS_MACOS:
            res = run_command(["ifconfig"], timeout=5)
            if res.returncode == 127:
                results.append(
                    make_check(
                        "vpn_interfaces",
                        CheckStatus.SKIPPED,
                        "macOS required",
                    )
                )
                return results

            if res.returncode == 0:
                interfaces = re.findall(r"^(utun\d+):", res.stdout, re.MULTILINE)
                if interfaces:
                    results.append(
                        make_check(
                            "vpn_interfaces",
                            CheckStatus.PASS,
                            f"Found VPN tunnel interfaces: {', '.join(interfaces)}",
                            interfaces=interfaces,
                        )
                    )
                else:
                    results.append(
                        make_check(
                            "vpn_interfaces",
                            CheckStatus.WARN,
                            "No utun interfaces found; no VPN tunnel appears active",
                        )
                    )
            else:
                results.append(
                    make_check(
                        "vpn_interfaces",
                        CheckStatus.ERROR,
                        f"ifconfig failed: {res.stderr.strip()}",
                    )
                )
        else:
            # Linux fallback
            res = run_command(["ip", "link", "show"], timeout=5)
            if res.returncode == 0:
                tun_ifaces = re.findall(
                    r"\d+:\s+(tun\d+|wg\d+|utun\d+):", res.stdout
                )
                if tun_ifaces:
                    results.append(
                        make_check(
                            "vpn_interfaces",
                            CheckStatus.PASS,
                            f"Found VPN tunnel interfaces: {', '.join(tun_ifaces)}",
                            interfaces=tun_ifaces,
                        )
                    )
                else:
                    results.append(
                        make_check(
                            "vpn_interfaces",
                            CheckStatus.WARN,
                            "No tun/wg interfaces found; no VPN tunnel appears active",
                        )
                    )
            else:
                results.append(
                    make_check(
                        "vpn_interfaces",
                        CheckStatus.ERROR,
                        f"ip link failed: {res.stderr.strip()}",
                    )
                )
    except Exception as exc:
        results.append(
            make_check("vpn_interfaces", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# VPN-related processes
# ---------------------------------------------------------------------------

_VPN_PROCESS_NAMES = [
    "surfshark",
    "openvpn",
    "wireguard-go",
    "wireguard",
    "ipsec",
    "racoon",
    "nesessionmanager",
    "NESessionManager",
]


def check_vpn_processes() -> list[CheckResult]:
    """Scan for VPN-related processes."""
    results: list[CheckResult] = []

    try:
        ps = run_command(["ps", "aux"], timeout=5)
        if ps.returncode != 0:
            results.append(
                make_check(
                    "vpn_processes",
                    CheckStatus.ERROR,
                    f"ps command failed: {ps.stderr.strip()}",
                )
            )
            return results

        found: list[str] = []
        lower_out = ps.stdout.lower()
        for name in _VPN_PROCESS_NAMES:
            if name.lower() in lower_out:
                found.append(name)

        if found:
            results.append(
                make_check(
                    "vpn_processes",
                    CheckStatus.PASS,
                    f"VPN-related processes detected: {', '.join(found)}",
                    processes=found,
                )
            )
        else:
            results.append(
                make_check(
                    "vpn_processes",
                    CheckStatus.WARN,
                    "No VPN-related processes detected",
                )
            )
    except Exception as exc:
        results.append(
            make_check("vpn_processes", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def run_all_vpn_checks() -> list[CheckResult]:
    """Run every VPN readiness check and return combined results."""
    results: list[CheckResult] = []
    results.extend(check_vpn_client())
    results.extend(check_vpn_ports())
    results.extend(check_vpn_interfaces())
    results.extend(check_vpn_processes())
    return results
