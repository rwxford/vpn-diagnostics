"""Interference analysis engine.

Cross-references diagnostic check results to detect patterns of VPN
connectivity interference and produces targeted recommendations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vpndiag.reporting.models import CheckResult, CheckStatus


@dataclass
class AnalysisResult:
    """Outcome of the interference correlation analysis."""

    interference_detected: bool = False
    confidence: str = "low"  # "high", "medium", or "low"
    interfering_component: str | None = None
    evidence: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""

        return {
            "interference_detected": self.interference_detected,
            "confidence": self.confidence,
            "interfering_component": self.interfering_component,
            "evidence": list(self.evidence),
            "recommendations": list(self.recommendations),
        }


# Recommendation strings kept as constants to avoid duplication.
_REC_SENTINELONE_WHITELIST = (
    "Request IT to whitelist SurfShark VPN in SentinelOne"
    " network extension policy"
)
_REC_PORT_BLOCK = (
    "Network may be blocking VPN protocols."
    " Try TCP/443 (OpenVPN over SSL)"
)
_REC_CAPTIVE_PORTAL = (
    "Complete captive portal authentication before connecting VPN"
)
_REC_HOTSPOT_WORKAROUND = (
    "Workaround: Connect VPN via phone hotspot,"
    " then switch to public WiFi"
)


def _find_check(checks: list[CheckResult], prefix: str) -> CheckResult | None:
    """Return the first check whose name starts with *prefix*, or ``None``."""

    for check in checks:
        if check.name.lower().startswith(prefix.lower()):
            return check
    return None


def _check_passed(check: CheckResult | None) -> bool:
    return check is not None and check.status == CheckStatus.PASS


def _check_failed(check: CheckResult | None) -> bool:
    return check is not None and check.status == CheckStatus.FAIL


def _check_warned(check: CheckResult | None) -> bool:
    return check is not None and check.status == CheckStatus.WARN


def _has_detail_flag(check: CheckResult | None, key: str) -> bool:
    """Return ``True`` if *check* has a truthy detail value for *key*."""

    if check is None:
        return False
    return bool(check.details.get(key))


def analyze_results(checks: list[CheckResult]) -> AnalysisResult:
    """Correlate *checks* to detect interference patterns.

    The analysis walks through a priority-ordered set of heuristics:

    1. SentinelOne network extension active + VPN ports blocked + internet
       works = HIGH confidence SentinelOne interference.
    2. VPN ports blocked + endpoint protection active (no network extension)
       = MEDIUM confidence, could be firewall.
    3. VPN ports blocked + no endpoint protection = LOW confidence,
       likely network-level block.
    4. VPN ports open but VPN still fails = investigate DNS, captive
       portal, or client issues.
    5. Captive portal detected = warn that it needs resolution first.
    """

    result = AnalysisResult()

    # Locate relevant checks by name prefix convention.
    internet_check = _find_check(checks, "internet")
    vpn_port_check = _find_check(checks, "vpn_port")
    endpoint_check = _find_check(checks, "endpoint")
    captive_check = _find_check(checks, "captive")
    vpn_conn_check = _find_check(checks, "vpn_connection")
    dns_check = _find_check(checks, "dns")
    firewall_check = _find_check(checks, "firewall")

    internet_ok = _check_passed(internet_check)
    vpn_ports_blocked = _check_failed(vpn_port_check)
    endpoint_active = _check_warned(endpoint_check) or _check_failed(endpoint_check)
    sentinel_network_ext = _has_detail_flag(endpoint_check, "network_extension")
    captive_portal = _check_warned(captive_check) or _check_failed(captive_check)
    vpn_conn_failed = _check_failed(vpn_conn_check)

    # --- Rule (e): captive portal takes precedence as an advisory. ---
    if captive_portal:
        result.evidence.append("Captive portal detected on this network")
        result.recommendations.append(_REC_CAPTIVE_PORTAL)

    # --- Rule (a): SentinelOne with network extension interference. ---
    if sentinel_network_ext and vpn_ports_blocked and internet_ok:
        result.interference_detected = True
        result.confidence = "high"
        result.interfering_component = "SentinelOne Network Extension"
        result.evidence.append(
            "SentinelOne network extension is active"
        )
        result.evidence.append("VPN ports are blocked")
        result.evidence.append(
            "General internet connectivity is working"
        )
        result.recommendations.append(_REC_SENTINELONE_WHITELIST)
        result.recommendations.append(_REC_HOTSPOT_WORKAROUND)
        return result

    # --- Rule (b): endpoint protection without network extension. ---
    if vpn_ports_blocked and endpoint_active and not sentinel_network_ext:
        result.interference_detected = True
        result.confidence = "medium"
        result.interfering_component = "Endpoint protection or local firewall"
        result.evidence.append(
            "Endpoint protection software is active"
        )
        result.evidence.append("VPN ports are blocked")
        if internet_ok:
            result.evidence.append(
                "General internet connectivity is working"
            )
        result.recommendations.append(_REC_PORT_BLOCK)
        result.recommendations.append(_REC_HOTSPOT_WORKAROUND)
        return result

    # --- Rule (c): ports blocked, no endpoint protection. ---
    if vpn_ports_blocked and not endpoint_active:
        result.interference_detected = True
        result.confidence = "low"
        result.interfering_component = "Network-level port blocking"
        result.evidence.append(
            "VPN ports are blocked"
        )
        result.evidence.append(
            "No endpoint protection software detected"
        )
        result.recommendations.append(_REC_PORT_BLOCK)
        result.recommendations.append(_REC_HOTSPOT_WORKAROUND)
        return result

    # --- Rule (d): ports open but VPN still fails. ---
    if not vpn_ports_blocked and vpn_conn_failed:
        result.interference_detected = False
        result.confidence = "low"
        result.interfering_component = None

        if _check_failed(dns_check):
            result.evidence.append("DNS resolution is failing")
            result.recommendations.append(
                "Check DNS settings; try using 1.1.1.1 or 8.8.8.8"
            )
        if captive_portal:
            result.evidence.append(
                "Captive portal may be interfering with VPN handshake"
            )
        if _check_failed(firewall_check):
            result.evidence.append(
                "Local firewall rules may be dropping VPN traffic"
            )

        if not result.evidence:
            result.evidence.append(
                "VPN ports are reachable but connection still fails"
            )
            result.recommendations.append(
                "Check VPN client configuration and credentials"
            )
        result.recommendations.append(_REC_HOTSPOT_WORKAROUND)
        return result

    # No clear interference pattern detected.
    if not result.evidence:
        result.evidence.append("No interference pattern detected")
    result.recommendations.append(_REC_HOTSPOT_WORKAROUND)
    return result


def correlate(checks: list[CheckResult]) -> dict[str, Any]:
    """Convenience wrapper that returns a plain dict for easy consumption.

    Performs its own name-based lookup against check results and returns
    a dict with the keys: ``confidence``, ``interference_detected``,
    ``summary``, ``captive_portal``, and ``warnings``.
    """

    out: dict[str, Any] = {
        "interference_detected": False,
        "confidence": "NONE",
        "summary": "",
        "captive_portal": False,
        "warnings": [],
    }

    by_name: dict[str, CheckResult] = {c.name: c for c in checks}

    # Captive-portal flag: any check that carries the detail flag or whose
    # name contains "captive" and has a non-PASS status.
    for check in checks:
        if check.details.get("captive_portal"):
            out["captive_portal"] = True
            out["warnings"].append(
                "Captive portal detected on this network"
            )
            break

    connectivity = by_name.get("connectivity")
    internet_ok = connectivity is not None and connectivity.status == CheckStatus.PASS

    vpn_ports = by_name.get("vpn_ports")
    ports_blocked = vpn_ports is not None and vpn_ports.status == CheckStatus.FAIL

    sentinelone = by_name.get("sentinelone")
    s1_active = sentinelone is not None and sentinelone.status in (
        CheckStatus.FAIL,
        CheckStatus.WARN,
    )

    endpoint = by_name.get("endpoint_protection")
    ep_active = endpoint is not None and endpoint.status in (
        CheckStatus.FAIL,
        CheckStatus.WARN,
    )

    if s1_active and ports_blocked and internet_ok:
        out["interference_detected"] = True
        out["confidence"] = "HIGH"
        out["summary"] = (
            "SentinelOne is likely interfering with VPN connectivity"
        )
    elif ports_blocked and ep_active:
        out["interference_detected"] = True
        out["confidence"] = "MEDIUM"
        out["summary"] = (
            "Endpoint protection may be interfering with VPN"
        )
    elif ports_blocked:
        out["interference_detected"] = True
        out["confidence"] = "LOW"
        out["summary"] = "VPN ports are blocked but cause is unclear"
    else:
        out["summary"] = "No clear interference pattern detected"

    return out
