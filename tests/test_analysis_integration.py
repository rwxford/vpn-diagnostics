"""Integration tests for the analysis engine using REAL emitted check names.

These fixtures mirror exactly what the check modules
(``vpndiag/checks/*.py``) produce, so they guard against the historical
bug where ``analyze_results`` matched on names the checks never emitted and
the SentinelOne verdict could never fire.
"""

from __future__ import annotations

from vpndiag.analysis.correlator import analyze_results, correlate
from vpndiag.reporting.models import CheckResult, CheckStatus, make_check
from vpndiag.workarounds.hotspot_switch import check_workaround_applicable


def _s1_high() -> list[CheckResult]:
    """Real SentinelOne network-extension block on public WiFi."""
    return [
        make_check("wifi_network", CheckStatus.PASS, "Connected", ssid="Airport_Free", network_type="wifi", public_wifi=True),
        make_check("http_connectivity", CheckStatus.PASS, "HTTP OK", http_code="204"),
        make_check("gateway_ping", CheckStatus.PASS, "Gateway reachable"),
        make_check("dns_resolve_google.com", CheckStatus.PASS, "Resolved"),
        make_check("vpn_port_udp_500", CheckStatus.FAIL, "IKEv2 blocked", label="IKEv2"),
        make_check("vpn_port_udp_51820", CheckStatus.FAIL, "WireGuard blocked", label="WireGuard"),
        make_check("sentinelone_process", CheckStatus.PASS, "SentinelOne process detected"),
        make_check(
            "sentinelone_network_extension",
            CheckStatus.WARN,
            "SentinelOne network extension is active; may interfere with VPN",
            extension="com.sentinelone.sentineld-shell.network-extension",
        ),
        make_check("endpoint_processes", CheckStatus.WARN, "detected", detected={"SentinelOne": ["SentinelAgent"]}),
        make_check("vpn_interfaces", CheckStatus.WARN, "No utun interfaces found"),
        make_check("vpn_client_running", CheckStatus.PASS, "SurfShark running"),
    ]


def _generic_edr_medium() -> list[CheckResult]:
    return [
        make_check("wifi_network", CheckStatus.PASS, "Connected", ssid="Cafe", network_type="wifi"),
        make_check("http_connectivity", CheckStatus.PASS, "HTTP OK"),
        make_check("vpn_port_tcp_443", CheckStatus.FAIL, "OpenVPN blocked", label="OpenVPN/SSL"),
        make_check("sentinelone_process", CheckStatus.WARN, "No SentinelOne process found running"),
        make_check("sentinelone_network_extension", CheckStatus.PASS, "No SentinelOne system extensions found"),
        make_check("endpoint_processes", CheckStatus.WARN, "detected", detected={"CrowdStrike": ["falcon-sensor"]}),
    ]


def _network_block_low() -> list[CheckResult]:
    return [
        make_check("wifi_network", CheckStatus.PASS, "Connected", ssid="Hotel", network_type="wifi"),
        make_check("http_connectivity", CheckStatus.PASS, "HTTP OK"),
        make_check("vpn_port_udp_1194", CheckStatus.FAIL, "OpenVPN blocked", label="OpenVPN"),
        make_check("sentinelone_process", CheckStatus.WARN, "No SentinelOne process found running"),
        make_check("sentinelone_network_extension", CheckStatus.PASS, "No SentinelOne system extensions found"),
        make_check("endpoint_processes", CheckStatus.PASS, "No known endpoint protection processes detected"),
    ]


def _clean() -> list[CheckResult]:
    return [
        make_check("wifi_network", CheckStatus.PASS, "Connected", ssid="Home", network_type="wifi"),
        make_check("http_connectivity", CheckStatus.PASS, "HTTP OK"),
        make_check("vpn_port_udp_500", CheckStatus.PASS, "IKEv2 reachable"),
        make_check("vpn_port_tcp_443", CheckStatus.PASS, "OpenVPN reachable"),
        make_check("vpn_interfaces", CheckStatus.PASS, "Found VPN tunnel interfaces: utun3"),
        make_check("endpoint_processes", CheckStatus.PASS, "None"),
    ]


class TestSentinelOneHigh:
    def test_high_confidence(self):
        result = analyze_results(_s1_high())
        assert result.interference_detected is True
        assert result.confidence == "high"

    def test_component_is_sentinelone(self):
        result = analyze_results(_s1_high())
        assert "SentinelOne" in (result.interfering_component or "")

    def test_playbook_has_sentinelone_and_hotspot(self):
        result = analyze_results(_s1_high())
        ids = {s["id"] for s in result.playbook}
        assert "sentinelone_block" in ids
        assert "hotspot_switch" in ids
        assert "it_escalation" in ids

    def test_legacy_correlate_agrees(self):
        out = correlate(_s1_high())
        assert out["confidence"] == "HIGH"
        assert "sentinel" in out["summary"].lower()


class TestGenericEndpointMedium:
    def test_medium_confidence(self):
        result = analyze_results(_generic_edr_medium())
        assert result.confidence == "medium"
        assert result.interference_detected is True

    def test_not_attributed_to_sentinelone(self):
        result = analyze_results(_generic_edr_medium())
        assert "SentinelOne" not in (result.interfering_component or "")


class TestNetworkBlockLow:
    def test_low_confidence(self):
        result = analyze_results(_network_block_low())
        assert result.confidence == "low"
        assert result.interference_detected is True
        ids = {s["id"] for s in result.playbook}
        assert "network_block" in ids


class TestClean:
    def test_no_interference(self):
        result = analyze_results(_clean())
        assert result.interference_detected is False

    def test_playbook_mentions_tunnel(self):
        result = analyze_results(_clean())
        ids = {s["id"] for s in result.playbook}
        # A tunnel is present, so we should not be nagging about blocks.
        assert "sentinelone_block" not in ids
        assert "hotspot_switch" not in ids


class TestWorkaroundApplicability:
    def test_applicable_for_sentinelone_pattern(self):
        assert check_workaround_applicable(_s1_high()) is True

    def test_not_applicable_when_clean(self):
        assert check_workaround_applicable(_clean()) is False
