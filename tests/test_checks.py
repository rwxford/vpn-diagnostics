"""Tests for vpndiag.checks — diagnostic check functions.

All checks are tested with mocked subprocess calls so that tests run
on any platform (including Linux CI) without needing macOS binaries.

NOTE: vpndiag.checks must be implemented before these tests can pass.
They define the expected interface (TDD).
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from vpndiag.checks.network import check_wifi_network, check_connectivity
from vpndiag.checks.vpn import check_vpn_client
from vpndiag.checks.endpoint import check_sentinelone
from vpndiag.checks.firewall import check_macos_firewall
from vpndiag.reporting.models import CheckResult, CheckStatus
from vpndiag.utils.commands import CommandResult


# ── helpers ────────────────────────────────────────────────────────────


def _ok(stdout: str = "", cmd: list[str] | None = None) -> CommandResult:
    """Build a successful CommandResult."""
    return CommandResult(
        stdout=stdout, stderr="", returncode=0,
        timed_out=False, command=cmd or [],
    )


def _fail(stderr: str = "", code: int = 1, cmd: list[str] | None = None) -> CommandResult:
    """Build a failing CommandResult."""
    return CommandResult(
        stdout="", stderr=stderr, returncode=code,
        timed_out=False, command=cmd or [],
    )


def _not_found(binary: str) -> CommandResult:
    """Build a binary-not-found CommandResult."""
    return CommandResult(
        stdout="", stderr=f"Binary not found: {binary}",
        returncode=127, timed_out=False, command=[binary],
    )


def _assert_check_results(results: list) -> None:
    """All check functions must return a list of CheckResult."""
    assert isinstance(results, list)
    for r in results:
        assert isinstance(r, CheckResult)


# ── check_wifi_network ────────────────────────────────────────────────


class TestCheckWifiNetwork:
    """check_wifi_network parses macOS and Linux output."""

    MACOS_AIRPORT_OUTPUT = (
        "     agrCtlRSSI: -55\n"
        "     agrExtRSSI: 0\n"
        "    agrCtlNoise: -88\n"
        "          state: running\n"
        "            SSID: OfficeWiFi\n"
        "           BSSID: aa:bb:cc:dd:ee:ff\n"
    )

    @patch("vpndiag.checks.network.run_command")
    def test_macos_output_parsed(self, mock_run):
        mock_run.return_value = _ok(self.MACOS_AIRPORT_OUTPUT)
        results = check_wifi_network()
        _assert_check_results(results)
        assert len(results) >= 1
        # At least one result should reference WiFi/SSID.
        messages = " ".join(r.message.lower() for r in results)
        assert "wifi" in messages or "ssid" in messages or "network" in messages

    LINUX_IWCONFIG_OUTPUT = (
        "wlan0     IEEE 802.11  ESSID:\"HomeNet\"\n"
        "          Mode:Managed  Frequency:5.18 GHz  Access Point: 11:22:33:44:55:66\n"
        "          Link Quality=70/70  Signal level=-40 dBm\n"
    )

    @patch("vpndiag.checks.network.run_command")
    def test_linux_fallback(self, mock_run):
        # First call (macOS airport) fails; second call (iwconfig) succeeds.
        mock_run.side_effect = [
            _not_found("/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"),
            _ok(self.LINUX_IWCONFIG_OUTPUT),
        ]
        results = check_wifi_network()
        _assert_check_results(results)

    @patch("vpndiag.checks.network.run_command")
    def test_no_wifi_tool_available(self, mock_run):
        mock_run.return_value = _not_found("airport")
        results = check_wifi_network()
        _assert_check_results(results)
        # Should not raise; returns an ERROR or SKIPPED result.
        statuses = {r.status for r in results}
        assert statuses & {CheckStatus.ERROR, CheckStatus.SKIPPED, CheckStatus.WARN}


# ── check_connectivity ────────────────────────────────────────────────


class TestCheckConnectivity:
    """check_connectivity probes external hosts."""

    @patch("vpndiag.checks.network.run_command")
    def test_internet_reachable(self, mock_run):
        mock_run.return_value = _ok("PING 8.8.8.8: 64 bytes, time=10ms")
        results = check_connectivity()
        _assert_check_results(results)
        statuses = {r.status for r in results}
        assert CheckStatus.PASS in statuses

    @patch("vpndiag.checks.network.run_command")
    def test_internet_unreachable(self, mock_run):
        mock_run.return_value = _fail("Request timeout", code=2)
        results = check_connectivity()
        _assert_check_results(results)
        statuses = {r.status for r in results}
        assert statuses & {CheckStatus.FAIL, CheckStatus.ERROR}

    @patch("vpndiag.checks.network.run_command")
    def test_never_raises(self, mock_run):
        mock_run.side_effect = Exception("unexpected")
        # Should catch internally and return an ERROR CheckResult.
        results = check_connectivity()
        _assert_check_results(results)


# ── check_vpn_client ──────────────────────────────────────────────────


class TestCheckVpnClient:
    """check_vpn_client looks for known VPN client processes."""

    @patch("vpndiag.checks.vpn.run_command")
    def test_surfshark_found(self, mock_run):
        mock_run.return_value = _ok(
            "  501 12345  0.0  0.1 SurfsharkVPN\n"
        )
        results = check_vpn_client()
        _assert_check_results(results)
        messages = " ".join(r.message.lower() for r in results)
        assert "surfshark" in messages or "vpn" in messages

    @patch("vpndiag.checks.vpn.run_command")
    def test_no_vpn_client(self, mock_run):
        mock_run.return_value = _ok("")
        results = check_vpn_client()
        _assert_check_results(results)


# ── check_sentinelone ─────────────────────────────────────────────────


class TestCheckSentinelOne:
    """check_sentinelone detects the SentinelOne agent."""

    @patch("vpndiag.checks.endpoint.run_command")
    def test_detected(self, mock_run):
        mock_run.return_value = _ok(
            "com.sentinelone.sentineld  12345  running\n"
        )
        results = check_sentinelone()
        _assert_check_results(results)
        statuses = {r.status for r in results}
        assert statuses & {CheckStatus.FAIL, CheckStatus.WARN}

    @patch("vpndiag.checks.endpoint.run_command")
    def test_not_detected(self, mock_run):
        mock_run.return_value = _ok("")
        results = check_sentinelone()
        _assert_check_results(results)
        statuses = {r.status for r in results}
        assert CheckStatus.PASS in statuses


# ── check_macos_firewall ──────────────────────────────────────────────


class TestCheckMacosFirewall:
    """check_macos_firewall reads the macOS Application Firewall state."""

    @patch("vpndiag.checks.firewall.run_command")
    def test_firewall_enabled(self, mock_run):
        mock_run.return_value = _ok("Firewall is enabled. (State = 1)")
        results = check_macos_firewall()
        _assert_check_results(results)
        statuses = {r.status for r in results}
        assert statuses & {CheckStatus.WARN, CheckStatus.FAIL}

    @patch("vpndiag.checks.firewall.run_command")
    def test_firewall_disabled(self, mock_run):
        mock_run.return_value = _ok("Firewall is disabled. (State = 0)")
        results = check_macos_firewall()
        _assert_check_results(results)
        statuses = {r.status for r in results}
        assert CheckStatus.PASS in statuses

    @patch("vpndiag.checks.firewall.run_command")
    def test_command_not_available(self, mock_run):
        mock_run.return_value = _not_found("socketfilterfw")
        results = check_macos_firewall()
        _assert_check_results(results)
        # Returns SKIPPED or ERROR, never raises.
        statuses = {r.status for r in results}
        assert statuses & {CheckStatus.SKIPPED, CheckStatus.ERROR, CheckStatus.WARN}


# ── contract: all checks return list[CheckResult], never raise ────────


class TestCheckContracts:
    """Every check function returns list[CheckResult] and never raises."""

    ALL_CHECKS = [
        check_wifi_network,
        check_connectivity,
        check_vpn_client,
        check_sentinelone,
        check_macos_firewall,
    ]

    @patch("vpndiag.checks.firewall.run_command")
    @patch("vpndiag.checks.endpoint.run_command")
    @patch("vpndiag.checks.vpn.run_command")
    @patch("vpndiag.checks.network.run_command")
    def test_all_return_list(self, *mocks):
        for m in mocks:
            m.return_value = _ok("")
        for fn in self.ALL_CHECKS:
            results = fn()
            _assert_check_results(results)
