"""Tests for vpndiag.utils.privacy — data sanitization utilities."""

from __future__ import annotations

import pytest

from vpndiag.utils.privacy import redact_ip, redact_mac, sanitize_report, sanitize_ssid


# ── redact_ip ──────────────────────────────────────────────────────────


class TestRedactIPv4:
    """IPv4 addresses have their last octet replaced with ``xxx``."""

    def test_standard_private(self):
        assert redact_ip("192.168.1.100") == "192.168.1.xxx"

    def test_loopback(self):
        assert redact_ip("127.0.0.1") == "127.0.0.xxx"

    def test_public_address(self):
        assert redact_ip("8.8.8.8") == "8.8.8.xxx"

    def test_with_surrounding_whitespace(self):
        assert redact_ip("  10.0.0.1  ") == "10.0.0.xxx"


class TestRedactIPv6:
    """IPv6 addresses have their last four groups replaced with ``xxxx``."""

    def test_full_ipv6(self):
        result = redact_ip("2001:0db8:85a3:0000:0000:8a2e:0370:7334")
        assert result == "2001:0db8:85a3:0000:xxxx:xxxx:xxxx:xxxx"

    def test_shortened_ipv6(self):
        result = redact_ip("fe80::1:2:3:4:5")
        # 7 colon-separated parts after splitting on ":"
        parts = result.split(":")
        assert parts[-4:] == ["xxxx", "xxxx", "xxxx", "xxxx"]

    def test_link_local(self):
        result = redact_ip("fe80:0000:0000:0000:aabb:ccdd:eeff:0011")
        assert result == "fe80:0000:0000:0000:xxxx:xxxx:xxxx:xxxx"


class TestRedactIPInvalid:
    """Invalid or unrecognised inputs are returned unchanged."""

    def test_plain_text(self):
        assert redact_ip("not-an-ip") == "not-an-ip"

    def test_empty_string(self):
        assert redact_ip("") == ""

    def test_hostname(self):
        assert redact_ip("example.com") == "example.com"

    def test_partial_ipv4(self):
        assert redact_ip("192.168.1") == "192.168.1"


# ── redact_mac ─────────────────────────────────────────────────────────


class TestRedactMac:
    """MAC addresses have their last three octets replaced with ``xx``."""

    def test_colon_separated(self):
        assert redact_mac("AA:BB:CC:DD:EE:FF") == "AA:BB:CC:xx:xx:xx"

    def test_hyphen_separated(self):
        assert redact_mac("AA-BB-CC-DD-EE-FF") == "AA-BB-CC-xx-xx-xx"

    def test_lowercase(self):
        assert redact_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:xx:xx:xx"

    def test_invalid_mac(self):
        assert redact_mac("not-a-mac") == "not-a-mac"

    def test_empty_string(self):
        assert redact_mac("") == ""

    def test_with_whitespace(self):
        assert redact_mac("  AA:BB:CC:DD:EE:FF  ") == "AA:BB:CC:xx:xx:xx"


# ── sanitize_ssid ─────────────────────────────────────────────────────


class TestSanitizeSSID:
    """SSIDs longer than 3 chars are truncated; shorter ones pass through."""

    def test_long_ssid(self):
        assert sanitize_ssid("MyHomeNetwork") == "MyH***"

    def test_exactly_four_chars(self):
        assert sanitize_ssid("ABCD") == "ABC***"

    def test_three_chars(self):
        assert sanitize_ssid("ABC") == "ABC"

    def test_two_chars(self):
        assert sanitize_ssid("AB") == "AB"

    def test_empty_string(self):
        assert sanitize_ssid("") == ""

    def test_single_char(self):
        assert sanitize_ssid("X") == "X"


# ── sanitize_report ───────────────────────────────────────────────────


class TestSanitizeReport:
    """sanitize_report deep-walks dicts, redacting known sensitive fields."""

    def test_redacts_ip_field(self):
        data = {"ip": "10.0.0.5"}
        result = sanitize_report(data)
        assert result["ip"] == "10.0.0.xxx"

    def test_redacts_mac_field(self):
        data = {"mac_address": "11:22:33:44:55:66"}
        result = sanitize_report(data)
        assert result["mac_address"] == "11:22:33:xx:xx:xx"

    def test_redacts_ssid_field(self):
        data = {"ssid": "CoffeeShopWiFi"}
        result = sanitize_report(data)
        assert result["ssid"] == "Cof***"

    def test_nested_dict(self):
        data = {"network": {"gateway": "192.168.0.1", "bssid": "AA:BB:CC:DD:EE:FF"}}
        result = sanitize_report(data)
        assert result["network"]["gateway"] == "192.168.0.xxx"
        assert result["network"]["bssid"] == "AA:BB:CC:xx:xx:xx"

    def test_list_of_dicts(self):
        data = {"servers": [{"ip": "1.2.3.4"}, {"ip": "5.6.7.8"}]}
        result = sanitize_report(data)
        assert result["servers"][0]["ip"] == "1.2.3.xxx"
        assert result["servers"][1]["ip"] == "5.6.7.xxx"

    def test_does_not_mutate_original(self):
        data = {"ip": "10.0.0.5"}
        sanitize_report(data)
        assert data["ip"] == "10.0.0.5"

    def test_non_sensitive_fields_unchanged(self):
        data = {"hostname": "myhost", "status": "ok"}
        result = sanitize_report(data)
        assert result == data

    def test_case_insensitive_field_matching(self):
        data = {"IP": "172.16.0.1"}
        result = sanitize_report(data)
        # _SENSITIVE_FIELDS keys are lowercase; dict key lookup lowercases.
        assert result["IP"] == "172.16.0.xxx"
