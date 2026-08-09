"""Network environment diagnostic checks.

Detects WiFi state, connectivity, DNS configuration, and captive portals.
Prefers macOS-specific commands but falls back to Linux equivalents.
"""

from __future__ import annotations

import platform
import re
import socket
from typing import Any

from vpndiag.reporting.models import CheckResult, CheckStatus, make_check
from vpndiag.utils.commands import CommandResult, run_command

_IS_MACOS = platform.system() == "Darwin"

# ---------------------------------------------------------------------------
# WiFi detection
# ---------------------------------------------------------------------------


_HOTSPOT_SSID_HINTS = (
    "iphone",
    "android",
    "hotspot",
    "’s iphone",
    "'s iphone",
)


def _classify_ssid(ssid: str) -> str:
    """Best-effort network type from an SSID ("hotspot" or "wifi")."""

    low = ssid.lower()
    if any(hint in low for hint in _HOTSPOT_SSID_HINTS):
        return "hotspot"
    return "wifi"


def _macos_wifi_attributes() -> dict[str, Any]:
    """Return best-effort security_type / signal_strength on macOS.

    Uses ``system_profiler SPAirPortDataType``. Returns an empty dict when
    the data is unavailable so callers can merge it unconditionally.
    """

    attrs: dict[str, Any] = {}
    res = run_command(
        ["system_profiler", "SPAirPortDataType"], timeout=8
    )
    if res.returncode != 0 or not res.stdout:
        return attrs

    # The "Current Network Information" block lists the active SSID followed
    # by indented attributes such as "Security" and "Signal / Noise".
    sec = re.search(r"Security:\s*(.+)", res.stdout)
    if sec:
        security = sec.group(1).strip()
        attrs["security_type"] = security
        # Open / no-password networks are the classic "public WiFi".
        if re.search(r"\bnone\b|\bopen\b", security, re.IGNORECASE):
            attrs["public_wifi"] = True
    sig = re.search(r"Signal\s*/\s*Noise:\s*(-?\d+)", res.stdout)
    if sig:
        attrs["signal_strength"] = int(sig.group(1))
    return attrs


def check_wifi_network() -> list[CheckResult]:
    """Detect the current WiFi network and connection status."""
    results: list[CheckResult] = []

    try:
        if _IS_MACOS:
            result = run_command(
                ["networksetup", "-getairportnetwork", "en0"],
            )
            if result.returncode == 127:
                results.append(
                    make_check(
                        "wifi_network",
                        CheckStatus.SKIPPED,
                        "macOS required",
                    )
                )
                return results

            if result.returncode == 0:
                # Output: "Current Wi-Fi Network: <SSID>"
                match = re.search(
                    r"Current Wi-Fi Network:\s*(.+)", result.stdout
                )
                if match:
                    ssid = match.group(1).strip()
                    wifi_details = {
                        "ssid": ssid,
                        "network_type": _classify_ssid(ssid),
                    }
                    wifi_details.update(_macos_wifi_attributes())
                    results.append(
                        make_check(
                            "wifi_network",
                            CheckStatus.PASS,
                            f"Connected to WiFi network: {ssid}",
                            **wifi_details,
                        )
                    )
                else:
                    results.append(
                        make_check(
                            "wifi_network",
                            CheckStatus.WARN,
                            "WiFi adapter found but not connected to any network",
                        )
                    )
            else:
                results.append(
                    make_check(
                        "wifi_network",
                        CheckStatus.FAIL,
                        f"Failed to query WiFi: {result.stderr.strip()}",
                    )
                )
        else:
            # Linux fallback: try nmcli first, then iwconfig
            ssid = _linux_wifi_ssid()
            if ssid is not None:
                results.append(
                    make_check(
                        "wifi_network",
                        CheckStatus.PASS,
                        f"Connected to WiFi network: {ssid}",
                        ssid=ssid,
                        network_type=_classify_ssid(ssid),
                    )
                )
            else:
                results.append(
                    make_check(
                        "wifi_network",
                        CheckStatus.WARN,
                        "Could not detect WiFi network (not connected or no WiFi adapter)",
                    )
                )
    except Exception as exc:
        results.append(
            make_check("wifi_network", CheckStatus.ERROR, str(exc))
        )

    return results


def _linux_wifi_ssid() -> str | None:
    """Attempt to get WiFi SSID on Linux via nmcli or iwconfig."""
    nmcli = run_command(
        ["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"],
    )
    if nmcli.returncode == 0:
        for line in nmcli.stdout.splitlines():
            if line.startswith("yes:"):
                return line.split(":", 1)[1].strip()

    iwconfig = run_command(["iwconfig"], timeout=5)
    if iwconfig.returncode == 0:
        match = re.search(r'ESSID:"([^"]+)"', iwconfig.stdout)
        if match:
            return match.group(1)

    return None


# ---------------------------------------------------------------------------
# Connectivity
# ---------------------------------------------------------------------------

_DNS_TEST_HOSTS = ["google.com", "cloudflare.com"]
_CAPTIVE_PORTAL_URL = "http://clients3.google.com/generate_204"


def check_connectivity() -> list[CheckResult]:
    """Test DNS resolution, HTTP connectivity, and gateway reachability."""
    results: list[CheckResult] = []

    # DNS resolution
    for host in _DNS_TEST_HOSTS:
        try:
            addrs = socket.getaddrinfo(host, None)
            ips = sorted({a[4][0] for a in addrs})
            results.append(
                make_check(
                    f"dns_resolve_{host}",
                    CheckStatus.PASS,
                    f"Resolved {host} to {', '.join(ips)}",
                    host=host,
                    addresses=ips,
                )
            )
        except socket.gaierror as exc:
            results.append(
                make_check(
                    f"dns_resolve_{host}",
                    CheckStatus.FAIL,
                    f"Failed to resolve {host}: {exc}",
                    host=host,
                )
            )
        except Exception as exc:
            results.append(
                make_check(
                    f"dns_resolve_{host}",
                    CheckStatus.ERROR,
                    str(exc),
                )
            )

    # HTTP connectivity / captive portal
    try:
        curl = run_command(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", _CAPTIVE_PORTAL_URL],
            timeout=10,
        )
        if curl.returncode == 0:
            code = curl.stdout.strip()
            if code == "204":
                results.append(
                    make_check(
                        "http_connectivity",
                        CheckStatus.PASS,
                        "HTTP connectivity OK (no captive portal detected)",
                        http_code=code,
                        url=_CAPTIVE_PORTAL_URL,
                    )
                )
            else:
                results.append(
                    make_check(
                        "http_connectivity",
                        CheckStatus.WARN,
                        f"Unexpected HTTP status {code}; possible captive portal",
                        http_code=code,
                        url=_CAPTIVE_PORTAL_URL,
                    )
                )
        else:
            results.append(
                make_check(
                    "http_connectivity",
                    CheckStatus.FAIL,
                    f"HTTP request failed: {curl.stderr.strip()}",
                    url=_CAPTIVE_PORTAL_URL,
                )
            )
    except Exception as exc:
        results.append(
            make_check("http_connectivity", CheckStatus.ERROR, str(exc))
        )

    # Gateway ping
    try:
        gateway = _detect_gateway()
        if gateway:
            ping = run_command(["ping", "-c", "3", "-W", "2", gateway], timeout=10)
            if ping.returncode == 0:
                results.append(
                    make_check(
                        "gateway_ping",
                        CheckStatus.PASS,
                        f"Gateway {gateway} is reachable",
                        gateway=gateway,
                    )
                )
            else:
                results.append(
                    make_check(
                        "gateway_ping",
                        CheckStatus.FAIL,
                        f"Gateway {gateway} is unreachable",
                        gateway=gateway,
                        stderr=ping.stderr.strip(),
                    )
                )
        else:
            results.append(
                make_check(
                    "gateway_ping",
                    CheckStatus.WARN,
                    "Could not detect default gateway",
                )
            )
    except Exception as exc:
        results.append(
            make_check("gateway_ping", CheckStatus.ERROR, str(exc))
        )

    return results


def _detect_gateway() -> str | None:
    """Return the default gateway IP address."""
    if _IS_MACOS:
        res = run_command(["route", "-n", "get", "default"], timeout=5)
        if res.returncode == 0:
            match = re.search(r"gateway:\s*(\S+)", res.stdout)
            if match:
                return match.group(1)
    else:
        res = run_command(["ip", "route", "show", "default"], timeout=5)
        if res.returncode == 0:
            match = re.search(r"default via (\S+)", res.stdout)
            if match:
                return match.group(1)
    return None


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------


def check_dns() -> list[CheckResult]:
    """Inspect DNS server configuration, interception, and encryption."""
    results: list[CheckResult] = []

    # Get configured DNS servers
    try:
        servers = _get_dns_servers()
        if servers:
            results.append(
                make_check(
                    "dns_servers",
                    CheckStatus.PASS,
                    f"DNS servers: {', '.join(servers)}",
                    servers=servers,
                )
            )
        else:
            results.append(
                make_check(
                    "dns_servers",
                    CheckStatus.WARN,
                    "No DNS servers detected",
                )
            )
    except Exception as exc:
        results.append(
            make_check("dns_servers", CheckStatus.ERROR, str(exc))
        )

    # DNS interception check: resolve a well-known domain and see if the
    # answer comes from an unexpected range (e.g. a captive portal).
    try:
        test_host = "dns.google"
        expected_ips = {"8.8.8.8", "8.8.4.4"}
        addrs = socket.getaddrinfo(test_host, None, socket.AF_INET)
        resolved = {a[4][0] for a in addrs}
        if resolved & expected_ips:
            results.append(
                make_check(
                    "dns_interception",
                    CheckStatus.PASS,
                    f"{test_host} resolved to expected IPs",
                    resolved=sorted(resolved),
                    expected=sorted(expected_ips),
                )
            )
        else:
            results.append(
                make_check(
                    "dns_interception",
                    CheckStatus.WARN,
                    f"{test_host} resolved to unexpected IPs; DNS may be intercepted",
                    resolved=sorted(resolved),
                    expected=sorted(expected_ips),
                )
            )
    except socket.gaierror as exc:
        results.append(
            make_check(
                "dns_interception",
                CheckStatus.FAIL,
                f"Could not resolve {test_host}: {exc}",
            )
        )
    except Exception as exc:
        results.append(
            make_check("dns_interception", CheckStatus.ERROR, str(exc))
        )

    # DNS-over-HTTPS / DNS-over-TLS detection
    try:
        doh_detected = False
        if _IS_MACOS:
            res = run_command(["scutil", "--dns"], timeout=5)
            if res.returncode == 0 and (
                "DNS over HTTPS" in res.stdout
                or "DNS over TLS" in res.stdout
                or "doh" in res.stdout.lower()
            ):
                doh_detected = True
        else:
            # On Linux, check for systemd-resolved or stubby
            resolved = run_command(
                ["systemctl", "is-active", "systemd-resolved"], timeout=5
            )
            if resolved.returncode == 0 and "active" in resolved.stdout:
                conf = run_command(
                    ["resolvectl", "status"], timeout=5
                )
                if conf.returncode == 0 and (
                    "DNSOverTLS" in conf.stdout or "+DNS-over-TLS" in conf.stdout
                ):
                    doh_detected = True

        if doh_detected:
            results.append(
                make_check(
                    "dns_encryption",
                    CheckStatus.PASS,
                    "DNS-over-HTTPS or DNS-over-TLS detected",
                )
            )
        else:
            results.append(
                make_check(
                    "dns_encryption",
                    CheckStatus.WARN,
                    "No encrypted DNS (DoH/DoT) detected; DNS queries may be visible",
                )
            )
    except Exception as exc:
        results.append(
            make_check("dns_encryption", CheckStatus.ERROR, str(exc))
        )

    return results


def _get_dns_servers() -> list[str]:
    """Return a list of configured DNS server addresses."""
    servers: list[str] = []
    if _IS_MACOS:
        res = run_command(["scutil", "--dns"], timeout=5)
        if res.returncode == 0:
            for match in re.finditer(
                r"nameserver\[\d+\]\s*:\s*(\S+)", res.stdout
            ):
                addr = match.group(1)
                if addr not in servers:
                    servers.append(addr)
            if servers:
                return servers

    # Fallback: parse /etc/resolv.conf
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                match = re.match(r"\s*nameserver\s+(\S+)", line)
                if match:
                    addr = match.group(1)
                    if addr not in servers:
                        servers.append(addr)
    except OSError:
        pass

    return servers


# ---------------------------------------------------------------------------
# Captive portal
# ---------------------------------------------------------------------------

_APPLE_CAPTIVE_URL = "http://captive.apple.com"
_APPLE_CAPTIVE_EXPECTED = "Success"


def check_captive_portal() -> list[CheckResult]:
    """Detect captive portal interception using Apple's detection URL."""
    results: list[CheckResult] = []

    try:
        curl = run_command(
            ["curl", "-s", "-L", "--max-time", "5", _APPLE_CAPTIVE_URL],
            timeout=10,
        )
        if curl.returncode == 0:
            body = curl.stdout.strip()
            if _APPLE_CAPTIVE_EXPECTED in body:
                results.append(
                    make_check(
                        "captive_portal",
                        CheckStatus.PASS,
                        "No captive portal detected (Apple check passed)",
                        url=_APPLE_CAPTIVE_URL,
                    )
                )
            else:
                results.append(
                    make_check(
                        "captive_portal",
                        CheckStatus.WARN,
                        "Response from captive portal URL was intercepted",
                        url=_APPLE_CAPTIVE_URL,
                        body_snippet=body[:200],
                    )
                )
        else:
            results.append(
                make_check(
                    "captive_portal",
                    CheckStatus.FAIL,
                    f"Captive portal check failed: {curl.stderr.strip()}",
                    url=_APPLE_CAPTIVE_URL,
                )
            )
    except Exception as exc:
        results.append(
            make_check("captive_portal", CheckStatus.ERROR, str(exc))
        )

    return results


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def run_all_network_checks() -> list[CheckResult]:
    """Run every network diagnostic check and return combined results."""
    results: list[CheckResult] = []
    results.extend(check_wifi_network())
    results.extend(check_connectivity())
    results.extend(check_dns())
    results.extend(check_captive_portal())
    return results
