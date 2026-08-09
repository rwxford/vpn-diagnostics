"""Structured troubleshooting playbook.

Turns the signals extracted by :mod:`vpndiag.analysis.correlator` into an
ordered list of actionable troubleshooting steps. Each step carries the
evidence that triggered it and a confidence level so the same data can be
rendered in the terminal and in JSON / Markdown / HTML reports.

This module deliberately depends only on plain data (a signals ``dict``)
so it can be imported by the correlator without creating an import cycle.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TroubleshootingStep:
    """A single, evidence-backed troubleshooting action."""

    id: str
    title: str
    steps: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confidence: str = "info"  # "high" | "medium" | "low" | "info"
    category: str = "general"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""

        return {
            "id": self.id,
            "title": self.title,
            "steps": list(self.steps),
            "evidence": list(self.evidence),
            "confidence": self.confidence,
            "category": self.category,
        }


def _fmt_ports(ports: list[str]) -> str:
    return ", ".join(ports) if ports else "one or more VPN ports"


def build_playbook(signals: dict[str, Any]) -> list[TroubleshootingStep]:
    """Return an ordered troubleshooting playbook for the given *signals*.

    ``signals`` is the plain dict produced by the correlator. Steps are
    emitted in priority order and only when their triggering condition is
    met, so the resulting list reads as a top-to-bottom checklist.
    """

    steps: list[TroubleshootingStep] = []

    blocked_ports = signals.get("blocked_ports", [])
    ports_blocked = signals.get("vpn_ports_blocked", False)
    internet_ok = signals.get("internet_ok", False)
    s1_detected = signals.get("sentinelone_detected", False)
    s1_ne_active = signals.get("s1_ne_active", False)
    endpoint_active = signals.get("endpoint_active", False)
    endpoint_vendors = signals.get("endpoint_vendors", [])
    captive_portal = signals.get("captive_portal", False)
    dns_failed = signals.get("dns_failed", False)
    firewall_blocking = signals.get("firewall_blocking", False)
    tunnel_present = signals.get("tunnel_present", False)
    vpn_client_running = signals.get("vpn_client_running", True)

    # 1. Tunnel already up — nothing to troubleshoot.
    if tunnel_present:
        steps.append(
            TroubleshootingStep(
                id="tunnel_present",
                title="VPN tunnel appears to be up already",
                steps=[
                    "A utun/tun interface is present, so a tunnel exists.",
                    "Confirm your external IP matches the VPN server (not the"
                    " WiFi gateway) before assuming the VPN failed.",
                ],
                evidence=["An active VPN tunnel interface was detected"],
                confidence="info",
                category="vpn",
            )
        )

    # 2. Captive portal must be cleared before anything else.
    if captive_portal:
        steps.append(
            TroubleshootingStep(
                id="captive_portal",
                title="Complete captive-portal sign-in first",
                steps=[
                    "Open http://captive.apple.com (or any http:// site) in a"
                    " browser.",
                    "Complete the network's login / terms-of-service page.",
                    "Re-run vpndiag once the portal is cleared, then retry the"
                    " VPN.",
                ],
                evidence=["A captive portal was detected on this network"],
                confidence="high",
                category="network",
            )
        )

    # 3. SentinelOne network extension is the prime suspect.
    if s1_ne_active and ports_blocked:
        ev = ["SentinelOne network extension is active", "VPN ports are blocked"]
        if internet_ok:
            ev.append("General internet connectivity is working")
        steps.append(
            TroubleshootingStep(
                id="sentinelone_block",
                title="SentinelOne is likely blocking the VPN tunnel",
                steps=[
                    "This matches the known pattern: endpoint protection is"
                    " filtering VPN traffic while normal browsing works.",
                    "Use the hotspot workaround below to get connected now.",
                    "Escalate to IT to whitelist Surfshark in the SentinelOne"
                    " network-extension policy (attach the JSON report).",
                ],
                evidence=ev,
                confidence="high",
                category="endpoint",
            )
        )
    elif ports_blocked and endpoint_active and not s1_detected:
        vendors = ", ".join(endpoint_vendors) if endpoint_vendors else "endpoint protection"
        steps.append(
            TroubleshootingStep(
                id="endpoint_block",
                title=f"Endpoint protection or local firewall may be blocking the VPN ({vendors})",
                steps=[
                    "VPN ports are blocked while endpoint-protection software is"
                    " active.",
                    "Try switching Surfshark to OpenVPN over TCP/443 (see"
                    " below).",
                    "If it persists, escalate to IT with the JSON report.",
                ],
                evidence=[
                    "Endpoint protection software is active",
                    f"Blocked ports: {_fmt_ports(blocked_ports)}",
                ],
                confidence="medium",
                category="endpoint",
            )
        )
    elif ports_blocked and not endpoint_active:
        steps.append(
            TroubleshootingStep(
                id="network_block",
                title="The network itself appears to be blocking VPN ports",
                steps=[
                    "No endpoint-protection interference was detected, so this"
                    " looks like a network-level block.",
                    "Try OpenVPN over TCP/443, which is the hardest port for"
                    " networks to block.",
                    "The hotspot workaround below also bypasses network-level"
                    " blocks.",
                ],
                evidence=[
                    "VPN ports are blocked",
                    "No endpoint protection software detected",
                    f"Blocked ports: {_fmt_ports(blocked_ports)}",
                ],
                confidence="low",
                category="network",
            )
        )

    # 4. Hotspot workaround whenever ports are blocked.
    if ports_blocked:
        steps.append(
            TroubleshootingStep(
                id="hotspot_switch",
                title="Workaround: connect the VPN over a phone hotspot, then switch back",
                steps=[
                    "Enable Personal Hotspot on your phone.",
                    "Connect the Mac to the hotspot and start Surfshark.",
                    "Once the VPN shows connected, switch WiFi back to the"
                    " public network while keeping the tunnel up.",
                    "If the tunnel drops, repeat. Run `vpndiag --workaround`"
                    " for the full guide.",
                ],
                evidence=["VPN ports are blocked on the current network"],
                confidence="high",
                category="workaround",
            )
        )

        # 5. Protocol fallback.
        steps.append(
            TroubleshootingStep(
                id="protocol_fallback",
                title="Try the OpenVPN (TCP/443) protocol",
                steps=[
                    "In Surfshark, set the VPN protocol to OpenVPN (TCP).",
                    "TCP/443 looks like normal HTTPS and is rarely filtered.",
                    "Reconnect and re-run vpndiag to confirm.",
                ],
                evidence=[f"Blocked ports: {_fmt_ports(blocked_ports)}"],
                confidence="medium",
                category="vpn",
            )
        )

    # 6. DNS fallback.
    if dns_failed:
        steps.append(
            TroubleshootingStep(
                id="dns_fallback",
                title="Fix DNS resolution",
                steps=[
                    "DNS resolution is failing or being intercepted.",
                    "Set DNS servers to 1.1.1.1 and 8.8.8.8 in System"
                    " Settings > Network > Details > DNS.",
                    "Re-run vpndiag to confirm resolution works.",
                ],
                evidence=["DNS resolution failed or was intercepted"],
                confidence="medium",
                category="network",
            )
        )

    # 7. Local firewall.
    if firewall_blocking:
        steps.append(
            TroubleshootingStep(
                id="local_firewall",
                title="Unblock the VPN in your local firewall",
                steps=[
                    "A local firewall (Application Firewall or pf) is blocking"
                    " VPN ports or the Surfshark app.",
                    "System Settings > Network > Firewall: allow Surfshark.",
                    "Note: inspecting pf fully may require running vpndiag with"
                    " sudo.",
                ],
                evidence=["Local firewall rules appear to block VPN traffic"],
                confidence="medium",
                category="firewall",
            )
        )

    # 8. VPN client not running.
    if not vpn_client_running and not tunnel_present:
        steps.append(
            TroubleshootingStep(
                id="client_not_running",
                title="Start the Surfshark VPN client",
                steps=[
                    "No Surfshark process was detected.",
                    "Launch Surfshark and sign in before re-running vpndiag.",
                ],
                evidence=["No running Surfshark process was found"],
                confidence="low",
                category="vpn",
            )
        )

    # 9. IT escalation package whenever interference is suspected.
    if (s1_ne_active and ports_blocked) or (ports_blocked and endpoint_active):
        steps.append(
            TroubleshootingStep(
                id="it_escalation",
                title="Escalate to IT with an evidence bundle",
                steps=[
                    "Run: vpndiag --format json --output ./vpndiag-report",
                    "Attach the JSON report to the ticket.",
                    "Ask IT to whitelist Surfshark VPN in the SentinelOne"
                    " network-extension policy.",
                ],
                evidence=["Endpoint-protection interference is suspected"],
                confidence="info",
                category="escalation",
            )
        )

    # Fallback when nothing else applied but a connection still fails.
    if not steps:
        steps.append(
            TroubleshootingStep(
                id="no_pattern",
                title="No clear interference pattern detected",
                steps=[
                    "Basic connectivity and VPN ports look healthy.",
                    "If the VPN still fails, check the Surfshark client"
                    " configuration and credentials, then re-run vpndiag.",
                ],
                evidence=["No interference pattern matched"],
                confidence="info",
                category="general",
            )
        )

    return steps
