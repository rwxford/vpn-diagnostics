"""Tests for vpndiag.reporting.models — data models."""

from __future__ import annotations

import pytest

from vpndiag.reporting.models import CheckResult, CheckStatus, DiagnosticReport, make_check


# ── CheckStatus ────────────────────────────────────────────────────────


class TestCheckStatus:
    """CheckStatus enum members and their string values."""

    def test_pass(self):
        assert CheckStatus.PASS.value == "PASS"

    def test_fail(self):
        assert CheckStatus.FAIL.value == "FAIL"

    def test_warn(self):
        assert CheckStatus.WARN.value == "WARN"

    def test_error(self):
        assert CheckStatus.ERROR.value == "ERROR"

    def test_skipped(self):
        assert CheckStatus.SKIPPED.value == "SKIPPED"

    def test_total_members(self):
        assert len(CheckStatus) == 5


# ── CheckResult ────────────────────────────────────────────────────────


class TestCheckResult:
    """CheckResult creation and serialisation."""

    def test_creation(self):
        cr = CheckResult(
            name="test_check",
            status=CheckStatus.PASS,
            message="All good",
            details={"key": "value"},
            timestamp="2024-01-01T00:00:00Z",
        )
        assert cr.name == "test_check"
        assert cr.status == CheckStatus.PASS
        assert cr.message == "All good"
        assert cr.details == {"key": "value"}
        assert cr.timestamp == "2024-01-01T00:00:00Z"

    def test_default_details_empty(self):
        cr = CheckResult(name="x", status=CheckStatus.FAIL, message="bad")
        assert cr.details == {}
        assert cr.timestamp == ""

    def test_to_dict_keys(self):
        cr = CheckResult(
            name="n",
            status=CheckStatus.WARN,
            message="m",
            timestamp="ts",
        )
        d = cr.to_dict()
        assert set(d.keys()) == {"name", "status", "message", "details", "timestamp"}

    def test_to_dict_status_is_string(self):
        cr = CheckResult(name="n", status=CheckStatus.PASS, message="ok")
        d = cr.to_dict()
        assert d["status"] == "PASS"
        assert isinstance(d["status"], str)


# ── DiagnosticReport ──────────────────────────────────────────────────


class TestDiagnosticReport:
    """DiagnosticReport creation and serialisation."""

    @pytest.fixture()
    def sample_report(self) -> DiagnosticReport:
        checks = [
            CheckResult(
                name="check_a",
                status=CheckStatus.PASS,
                message="ok",
                timestamp="ts1",
            ),
            CheckResult(
                name="check_b",
                status=CheckStatus.FAIL,
                message="bad",
                timestamp="ts2",
            ),
        ]
        return DiagnosticReport(
            timestamp="2024-06-01T00:00:00Z",
            hostname="host1",
            os_version="macOS 14.0",
            checks=checks,
            analysis={"confidence": "HIGH"},
            recommendations=["Disable firewall"],
        )

    def test_creation(self, sample_report: DiagnosticReport):
        assert sample_report.hostname == "host1"
        assert len(sample_report.checks) == 2
        assert sample_report.analysis == {"confidence": "HIGH"}

    def test_to_dict_top_level_keys(self, sample_report: DiagnosticReport):
        d = sample_report.to_dict()
        expected_keys = {"timestamp", "hostname", "os_version", "checks", "analysis", "recommendations"}
        assert set(d.keys()) == expected_keys

    def test_to_dict_checks_serialised(self, sample_report: DiagnosticReport):
        d = sample_report.to_dict()
        assert isinstance(d["checks"], list)
        assert len(d["checks"]) == 2
        assert d["checks"][0]["name"] == "check_a"
        assert d["checks"][1]["status"] == "FAIL"

    def test_to_dict_recommendations_is_list(self, sample_report: DiagnosticReport):
        d = sample_report.to_dict()
        assert isinstance(d["recommendations"], list)
        assert d["recommendations"] == ["Disable firewall"]

    def test_default_empty_collections(self):
        report = DiagnosticReport(timestamp="t", hostname="h", os_version="v")
        assert report.checks == []
        assert report.analysis == {}
        assert report.recommendations == []


# ── make_check ─────────────────────────────────────────────────────────


class TestMakeCheck:
    """make_check helper auto-fills timestamp and forwards kwargs."""

    def test_timestamp_autofilled(self):
        cr = make_check("name", CheckStatus.PASS, "msg")
        assert cr.timestamp != ""
        # ISO format contains a "T" separator.
        assert "T" in cr.timestamp

    def test_details_from_kwargs(self):
        cr = make_check("name", CheckStatus.FAIL, "msg", foo="bar", count=42)
        assert cr.details == {"foo": "bar", "count": 42}

    def test_no_kwargs_empty_details(self):
        cr = make_check("name", CheckStatus.PASS, "msg")
        assert cr.details == {}

    def test_returns_check_result(self):
        cr = make_check("name", CheckStatus.WARN, "msg")
        assert isinstance(cr, CheckResult)
