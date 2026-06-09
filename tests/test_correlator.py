"""Tests for vpndiag.analysis.correlator — interference analysis logic.

The correlator examines a list of CheckResult objects and produces an
analysis dict describing the likely cause and confidence level of any
detected VPN interference.

NOTE: vpndiag.analysis.correlator must be implemented before these tests
can pass.  They define the expected interface (TDD).
"""

from __future__ import annotations

import pytest

from vpndiag.analysis.correlator import correlate
from vpndiag.reporting.models import CheckResult, CheckStatus


# ── helpers ────────────────────────────────────────────────────────────


def _make(name: str, status: CheckStatus, message: str, **details) -> CheckResult:
    """Shorthand for building a CheckResult without a real timestamp."""
    return CheckResult(
        name=name,
        status=status,
        message=message,
        details=details,
        timestamp="2024-01-01T00:00:00Z",
    )


def _high_confidence_checks() -> list[CheckResult]:
    """SentinelOne detected, VPN ports blocked, internet works."""
    return [
        _make("connectivity", CheckStatus.PASS, "Internet is reachable"),
        _make("vpn_ports", CheckStatus.FAIL, "VPN ports 51820/udp blocked",
              blocked_ports=["51820/udp"]),
        _make("sentinelone", CheckStatus.FAIL, "SentinelOne agent detected",
              product="SentinelOne", running=True),
        _make("wifi_network", CheckStatus.PASS, "Connected to WiFi"),
        _make("vpn_client", CheckStatus.PASS, "VPN client installed"),
    ]


def _medium_confidence_checks() -> list[CheckResult]:
    """VPN ports blocked, generic endpoint protection present."""
    return [
        _make("connectivity", CheckStatus.PASS, "Internet is reachable"),
        _make("vpn_ports", CheckStatus.FAIL, "VPN ports blocked",
              blocked_ports=["1194/tcp"]),
        _make("endpoint_protection", CheckStatus.WARN,
              "Generic endpoint protection detected",
              product="GenericEDR"),
        _make("wifi_network", CheckStatus.PASS, "Connected to WiFi"),
    ]


def _low_confidence_checks() -> list[CheckResult]:
    """VPN ports blocked, no endpoint protection found."""
    return [
        _make("connectivity", CheckStatus.PASS, "Internet is reachable"),
        _make("vpn_ports", CheckStatus.FAIL, "VPN ports blocked",
              blocked_ports=["443/tcp"]),
        _make("wifi_network", CheckStatus.PASS, "Connected to WiFi"),
    ]


def _captive_portal_checks() -> list[CheckResult]:
    """Captive portal detected."""
    return [
        _make("connectivity", CheckStatus.WARN, "Captive portal detected",
              captive_portal=True),
        _make("vpn_ports", CheckStatus.FAIL, "VPN ports blocked"),
        _make("wifi_network", CheckStatus.PASS, "Connected to WiFi"),
    ]


def _clean_checks() -> list[CheckResult]:
    """Everything passes, no issues."""
    return [
        _make("connectivity", CheckStatus.PASS, "Internet is reachable"),
        _make("vpn_ports", CheckStatus.PASS, "All VPN ports open"),
        _make("wifi_network", CheckStatus.PASS, "Connected to WiFi"),
        _make("vpn_client", CheckStatus.PASS, "VPN client running"),
        _make("dns", CheckStatus.PASS, "DNS resolves correctly"),
    ]


# ── tests ──────────────────────────────────────────────────────────────


class TestHighConfidence:
    """SentinelOne + blocked VPN ports + working internet => HIGH."""

    def test_confidence_is_high(self):
        result = correlate(_high_confidence_checks())
        assert result["confidence"] == "HIGH"

    def test_interference_detected(self):
        result = correlate(_high_confidence_checks())
        assert result.get("interference_detected") is True

    def test_mentions_sentinelone(self):
        result = correlate(_high_confidence_checks())
        summary = result.get("summary", "").lower()
        assert "sentinelone" in summary or "sentinel" in summary


class TestMediumConfidence:
    """VPN ports blocked + generic endpoint protection => MEDIUM."""

    def test_confidence_is_medium(self):
        result = correlate(_medium_confidence_checks())
        assert result["confidence"] == "MEDIUM"

    def test_interference_detected(self):
        result = correlate(_medium_confidence_checks())
        assert result.get("interference_detected") is True


class TestLowConfidence:
    """VPN ports blocked, no endpoint protection => LOW."""

    def test_confidence_is_low(self):
        result = correlate(_low_confidence_checks())
        assert result["confidence"] == "LOW"

    def test_interference_detected(self):
        result = correlate(_low_confidence_checks())
        assert result.get("interference_detected") is True


class TestCaptivePortal:
    """Captive portal detection produces a warning in analysis."""

    def test_captive_portal_flagged(self):
        result = correlate(_captive_portal_checks())
        assert result.get("captive_portal") is True

    def test_has_warning(self):
        result = correlate(_captive_portal_checks())
        warnings = result.get("warnings", [])
        has_portal_warning = any("captive" in w.lower() for w in warnings)
        assert has_portal_warning


class TestCleanResults:
    """All checks pass, no interference."""

    def test_no_interference(self):
        result = correlate(_clean_checks())
        assert result.get("interference_detected") is False

    def test_confidence_none_or_absent(self):
        result = correlate(_clean_checks())
        assert result.get("confidence") in (None, "NONE", "N/A")

    def test_no_warnings(self):
        result = correlate(_clean_checks())
        warnings = result.get("warnings", [])
        assert len(warnings) == 0
