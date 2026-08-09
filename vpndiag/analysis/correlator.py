"""Interference analysis engine.

Cross-references diagnostic check results to detect patterns of VPN
connectivity interference and produces targeted, evidence-backed
recommendations plus a structured troubleshooting playbook.

The check modules emit results under stable names (e.g.
``sentinelone_network_extension``, ``vpn_port_udp_500``,
``http_connectivity``). Earlier revisions of this module matched on a
different, ad-hoc set of names, so the real code path never fired. The
signal extractor below recognises the *actual* emitted names (and the
legacy short names used in older fixtures) via a single, tolerant pass so
both the live CLI and existing tests agree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vpndiag.reporting.models import CheckResult, CheckStatus
from vpndiag.workarounds.troubleshooting import build_playbook


@dataclass
class AnalysisResult:
    """Outcome of the interference correlation analysis."""

    interference_detected: bool = False
    confidence: str = "low"  # "high", "medium", or "low"
    interfering_component: str | None = None
    evidence: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    playbook: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""

        return {
            "interference_detected": self.interference_detected,
            "confidence": self.confidence,
            "interfering_component": self.interfering_component,
            "evidence": list(self.evidence),
            "recommendations": list(self.recommendations),
            "playbook": list(self.playbook),
        }


# ---------------------------------------------------------------------------
# Signal extraction
# ---------------------------------------------------------------------------


def _status(check: CheckResult | None) -> CheckStatus | None:
    return check.status if check is not None else None


def _extract_signals(checks: list[CheckResult]) -> dict[str, Any]:
    """Reduce raw check results to the booleans the rules operate on.

    Recognises the real emitted check names as well as the shorter legacy
    names (``connectivity``, ``vpn_ports``, ``sentinelone``,
    ``endpoint_protection``) used by older fixtures.
    """

    by_name = {c.name: c for c in checks}

    def any_status(pred) -> bool:
        return any(pred(c) for c in checks)

    def name_is(*names):
        return [by_name[n] for n in names if n in by_name]

    # -- internet / connectivity -------------------------------------------
    internet_ok = (
        _status(by_name.get("connectivity")) == CheckStatus.PASS
        or _status(by_name.get("http_connectivity")) == CheckStatus.PASS
        or _status(by_name.get("gateway_ping")) == CheckStatus.PASS
        or any_status(
            lambda c: c.name.startswith("dns_resolve_")
            and c.status == CheckStatus.PASS
        )
    )

    # -- VPN port blocking --------------------------------------------------
    port_checks = [
        c for c in checks if c.name == "vpn_ports" or c.name.startswith("vpn_port_")
    ]
    blocked = [c for c in port_checks if c.status == CheckStatus.FAIL]
    vpn_ports_blocked = bool(blocked)
    blocked_ports = sorted(
        {
            str(c.details.get("label") or c.details.get("port") or c.name)
            for c in blocked
        }
    )

    # -- generic endpoint protection ---------------------------------------
    endpoint_vendors: list[str] = []
    ep_processes = by_name.get("endpoint_processes")
    if ep_processes is not None and ep_processes.status in (
        CheckStatus.WARN,
        CheckStatus.FAIL,
    ):
        detected = ep_processes.details.get("detected") or {}
        if isinstance(detected, dict):
            endpoint_vendors = sorted(detected.keys())

    # -- SentinelOne --------------------------------------------------------
    # Presence is a *positive* signal only: the real checks emit WARN to mean
    # "SentinelOne not found", so detection must never key off WARN of a
    # sentinelone_* check. The network extension being WARN is the one
    # exception — that WARN means the extension is *active*.
    s1_ne = by_name.get("sentinelone_network_extension")
    s1_ne_active = _status(s1_ne) == CheckStatus.WARN or any_status(
        lambda c: bool(c.details.get("network_extension"))
    )
    sentinelone_detected = (
        s1_ne_active
        or _status(by_name.get("sentinelone_process")) == CheckStatus.PASS
        or _status(by_name.get("sentinelone_installed")) == CheckStatus.PASS
        or _status(by_name.get("sentinelone")) in (CheckStatus.FAIL, CheckStatus.WARN)
        or "SentinelOne" in endpoint_vendors
    )

    endpoint_active = (
        (ep_processes is not None and ep_processes.status in (CheckStatus.WARN, CheckStatus.FAIL))
        or _status(by_name.get("endpoint_protection")) in (CheckStatus.WARN, CheckStatus.FAIL)
        or _status(by_name.get("network_extensions")) == CheckStatus.WARN
        or sentinelone_detected
    )

    # -- captive portal -----------------------------------------------------
    captive_portal = (
        _status(by_name.get("captive_portal")) in (CheckStatus.WARN, CheckStatus.FAIL)
        or _status(by_name.get("http_connectivity")) == CheckStatus.WARN
        or any_status(lambda c: bool(c.details.get("captive_portal")))
    )

    # -- DNS ----------------------------------------------------------------
    dns_failed = (
        any_status(
            lambda c: c.name.startswith("dns_resolve_") and c.status == CheckStatus.FAIL
        )
        or _status(by_name.get("dns_interception")) == CheckStatus.FAIL
        or _status(by_name.get("dns")) == CheckStatus.FAIL
    )

    # -- local firewall -----------------------------------------------------
    firewall_blocking = (
        _status(by_name.get("pf_rules")) == CheckStatus.FAIL
        or _status(by_name.get("macos_firewall_blocked_apps")) == CheckStatus.FAIL
    )

    # -- VPN client / tunnel ------------------------------------------------
    tunnel_present = _status(by_name.get("vpn_interfaces")) == CheckStatus.PASS
    vpn_client_running = _status(by_name.get("vpn_client_running")) != CheckStatus.WARN
    if "vpn_client_running" not in by_name:
        vpn_client_running = True  # unknown -> don't nag

    # -- WiFi / network type ------------------------------------------------
    wifi = by_name.get("wifi_network") or by_name.get("network")
    on_wifi = False
    if wifi is not None:
        if wifi.details.get("network_type") in ("wifi", "hotspot"):
            on_wifi = True
        if wifi.details.get("public_wifi"):
            on_wifi = True
        if wifi.status == CheckStatus.PASS:
            on_wifi = True

    return {
        "internet_ok": internet_ok,
        "vpn_ports_blocked": vpn_ports_blocked,
        "blocked_ports": blocked_ports,
        "sentinelone_detected": sentinelone_detected,
        "s1_ne_active": s1_ne_active,
        "endpoint_active": endpoint_active,
        "endpoint_vendors": endpoint_vendors,
        "captive_portal": captive_portal,
        "dns_failed": dns_failed,
        "firewall_blocking": firewall_blocking,
        "tunnel_present": tunnel_present,
        "vpn_client_running": vpn_client_running,
        "on_wifi": on_wifi,
    }


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def analyze_results(checks: list[CheckResult]) -> AnalysisResult:
    """Correlate *checks* to detect interference patterns.

    Priority-ordered heuristics:

    1. SentinelOne network extension active + VPN ports blocked =>
       HIGH confidence SentinelOne interference (internet-OK corroborates).
    2. VPN ports blocked + endpoint protection (no SentinelOne) =>
       MEDIUM confidence.
    3. VPN ports blocked + no endpoint protection => LOW, network block.
    4. Ports open but tunnel absent / client down => investigate DNS,
       captive portal, firewall, or client.
    """

    sig = _extract_signals(checks)
    result = AnalysisResult()

    # Advisory: captive portal is called out but does not by itself set a
    # verdict.
    if sig["captive_portal"]:
        result.evidence.append("Captive portal detected on this network")

    # Rule (a): SentinelOne network extension interference.
    if sig["s1_ne_active"] and sig["vpn_ports_blocked"]:
        result.interference_detected = True
        result.confidence = "high"
        result.interfering_component = "SentinelOne Network Extension"
        result.evidence.append("SentinelOne network extension is active")
        result.evidence.append("VPN ports are blocked")
        if sig["internet_ok"]:
            result.evidence.append("General internet connectivity is working")

    # Rule (a'): SentinelOne present (agent/process) + ports blocked + net OK.
    elif sig["sentinelone_detected"] and sig["vpn_ports_blocked"] and sig["internet_ok"]:
        result.interference_detected = True
        result.confidence = "high"
        result.interfering_component = "SentinelOne"
        result.evidence.append("SentinelOne agent detected")
        result.evidence.append("VPN ports are blocked")
        result.evidence.append("General internet connectivity is working")

    # Rule (b): endpoint protection without SentinelOne.
    elif sig["vpn_ports_blocked"] and sig["endpoint_active"] and not sig["sentinelone_detected"]:
        result.interference_detected = True
        result.confidence = "medium"
        result.interfering_component = "Endpoint protection or local firewall"
        result.evidence.append("Endpoint protection software is active")
        result.evidence.append("VPN ports are blocked")
        if sig["internet_ok"]:
            result.evidence.append("General internet connectivity is working")

    # Rule (c): ports blocked, no endpoint protection.
    elif sig["vpn_ports_blocked"] and not sig["endpoint_active"]:
        result.interference_detected = True
        result.confidence = "low"
        result.interfering_component = "Network-level port blocking"
        result.evidence.append("VPN ports are blocked")
        result.evidence.append("No endpoint protection software detected")

    # Rule (d): ports open but something else is off.
    else:
        result.interference_detected = False
        result.confidence = "low"
        if sig["dns_failed"]:
            result.evidence.append("DNS resolution is failing")
        if sig["firewall_blocking"]:
            result.evidence.append("Local firewall rules may be dropping VPN traffic")
        if not result.evidence:
            result.evidence.append("No interference pattern detected")

    # Build the structured playbook and derive flat recommendation titles
    # (kept for backwards compatibility with the terminal/report renderers).
    playbook = build_playbook(sig)
    result.playbook = [step.to_dict() for step in playbook]
    result.recommendations = [step.title for step in playbook]

    return result


# ---------------------------------------------------------------------------
# Legacy dict wrapper
# ---------------------------------------------------------------------------


def correlate(checks: list[CheckResult]) -> dict[str, Any]:
    """Convenience wrapper returning a plain summary dict.

    Shares the same signal extractor as :func:`analyze_results` so the two
    can never drift apart. Returns keys: ``interference_detected``,
    ``confidence`` (upper-case or ``"NONE"``), ``summary``,
    ``captive_portal``, and ``warnings``.
    """

    analysis = analyze_results(checks)
    sig = _extract_signals(checks)

    out: dict[str, Any] = {
        "interference_detected": analysis.interference_detected,
        "confidence": "NONE",
        "summary": "",
        "captive_portal": bool(sig["captive_portal"]),
        "warnings": [],
    }

    if sig["captive_portal"]:
        out["warnings"].append("Captive portal detected on this network")

    if analysis.interference_detected:
        out["confidence"] = analysis.confidence.upper()
        component = (analysis.interfering_component or "").lower()
        if "sentinel" in component:
            out["summary"] = "SentinelOne is likely interfering with VPN connectivity"
        elif "endpoint" in component:
            out["summary"] = "Endpoint protection may be interfering with VPN"
        elif "network" in component:
            out["summary"] = "VPN ports are blocked but cause is unclear"
        else:
            out["summary"] = "VPN interference detected"
    else:
        out["summary"] = "No clear interference pattern detected"

    return out
