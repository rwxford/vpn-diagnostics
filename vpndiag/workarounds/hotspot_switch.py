"""Workaround guidance for VPN connectivity issues.

Provides structured instructions for the phone-hotspot-switch technique
that bypasses network-level VPN blocks on public WiFi.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from vpndiag.reporting.models import CheckResult, CheckStatus


@dataclass
class WorkaroundGuide:
    """Structured workaround instructions."""

    name: str
    description: str
    steps: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    success_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""

        return {
            "name": self.name,
            "description": self.description,
            "steps": list(self.steps),
            "prerequisites": list(self.prerequisites),
            "success_indicators": list(self.success_indicators),
        }


def get_hotspot_workaround() -> WorkaroundGuide:
    """Return the phone-hotspot-switch workaround guide.

    This technique works by establishing the VPN tunnel over an
    unrestricted mobile connection, then switching the WiFi adapter
    back to the target public network while the tunnel is still up.
    """

    return WorkaroundGuide(
        name="Phone Hotspot VPN Switch",
        description=(
            "Establish a VPN connection through an unrestricted phone"
            " hotspot, then switch back to the public WiFi network while"
            " keeping the VPN tunnel active."
        ),
        steps=[
            "Enable Personal Hotspot on your iPhone/Android",
            "On MacBook, disconnect from public WiFi",
            "Connect to phone hotspot WiFi network",
            "Open SurfShark and connect to VPN",
            "Verify VPN connection is established (check IP)",
            "While VPN is connected, switch WiFi back to public network",
            "Verify VPN tunnel remains active",
            "If tunnel drops, repeat from step 2",
        ],
        prerequisites=[
            "Smartphone with cellular data and hotspot capability",
            "SurfShark VPN client installed on MacBook",
            "Phone and MacBook in close proximity",
        ],
        success_indicators=[
            "VPN status shows connected after switching to public WiFi",
            "External IP matches VPN server, not public WiFi gateway",
            "Able to access internal resources through VPN tunnel",
        ],
    )


def check_workaround_applicable(checks: list[CheckResult]) -> bool:
    """Return ``True`` if the hotspot-switch workaround is likely useful.

    The workaround applies when the diagnostic pattern is: public WiFi
    detected, VPN ports are blocked, and endpoint protection software
    is present.
    """

    on_public_wifi = False
    vpn_blocked = False
    endpoint_detected = False

    for check in checks:
        name = check.name.lower()

        # Public WiFi detection.
        if name.startswith("internet") or name.startswith("network"):
            if check.details.get("network_type") == "wifi":
                on_public_wifi = True
            if check.details.get("public_wifi"):
                on_public_wifi = True

        # VPN port blocking.
        if name.startswith("vpn_port") and check.status == CheckStatus.FAIL:
            vpn_blocked = True

        # Endpoint protection presence.
        if name.startswith("endpoint") and check.status in (
            CheckStatus.WARN,
            CheckStatus.FAIL,
        ):
            endpoint_detected = True

    return on_public_wifi and vpn_blocked and endpoint_detected
