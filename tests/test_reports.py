"""Tests for vpndiag.reporting.json_report and markdown_report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vpndiag.reporting.json_report import generate_json_report, save_json_report
from vpndiag.reporting.markdown_report import generate_markdown_report, save_markdown_report
from vpndiag.reporting.models import CheckResult, CheckStatus, DiagnosticReport


# ── fixtures ───────────────────────────────────────────────────────────


@pytest.fixture()
def sample_report() -> DiagnosticReport:
    """A small but complete DiagnosticReport for testing."""
    checks = [
        CheckResult(
            name="connectivity",
            status=CheckStatus.PASS,
            message="Internet OK",
            details={"ip": "1.2.3.4"},
            timestamp="2024-01-01T00:00:00Z",
        ),
        CheckResult(
            name="vpn_ports",
            status=CheckStatus.FAIL,
            message="Port 51820 blocked",
            details={"blocked_ports": ["51820/udp"]},
            timestamp="2024-01-01T00:00:01Z",
        ),
        CheckResult(
            name="firewall",
            status=CheckStatus.WARN,
            message="Firewall enabled",
            timestamp="2024-01-01T00:00:02Z",
        ),
    ]
    return DiagnosticReport(
        timestamp="2024-01-01T00:00:00Z",
        hostname="testhost",
        os_version="macOS 14.5",
        checks=checks,
        analysis={"confidence": "HIGH", "interference_detected": True},
        recommendations=["Disable SentinelOne", "Check firewall rules"],
    )


# ── JSON report ────────────────────────────────────────────────────────


class TestGenerateJsonReport:
    """generate_json_report produces valid, complete JSON."""

    def test_valid_json(self, sample_report: DiagnosticReport):
        raw = generate_json_report(sample_report, sanitize=False)
        data = json.loads(raw)
        assert isinstance(data, dict)

    def test_top_level_keys(self, sample_report: DiagnosticReport):
        raw = generate_json_report(sample_report, sanitize=False)
        data = json.loads(raw)
        expected = {"timestamp", "hostname", "os_version", "checks", "analysis", "recommendations"}
        assert set(data.keys()) == expected

    def test_checks_serialised(self, sample_report: DiagnosticReport):
        raw = generate_json_report(sample_report, sanitize=False)
        data = json.loads(raw)
        assert len(data["checks"]) == 3
        assert data["checks"][0]["name"] == "connectivity"

    def test_sanitization_redacts_ip(self, sample_report: DiagnosticReport):
        raw = generate_json_report(sample_report, sanitize=True)
        data = json.loads(raw)
        ip_detail = data["checks"][0]["details"]["ip"]
        assert ip_detail == "1.2.3.xxx"

    def test_no_sanitization_preserves_ip(self, sample_report: DiagnosticReport):
        raw = generate_json_report(sample_report, sanitize=False)
        data = json.loads(raw)
        assert data["checks"][0]["details"]["ip"] == "1.2.3.4"


class TestSaveJsonReport:
    """save_json_report writes a file and returns the path."""

    def test_creates_file(self, sample_report: DiagnosticReport, tmp_path: Path):
        path = save_json_report(sample_report, str(tmp_path), sanitize=False)
        assert Path(path).exists()

    def test_file_is_valid_json(self, sample_report: DiagnosticReport, tmp_path: Path):
        path = save_json_report(sample_report, str(tmp_path), sanitize=False)
        content = Path(path).read_text(encoding="utf-8")
        data = json.loads(content)
        assert data["hostname"] == "testhost"

    def test_creates_output_dir(self, sample_report: DiagnosticReport, tmp_path: Path):
        subdir = tmp_path / "nested" / "output"
        path = save_json_report(sample_report, str(subdir), sanitize=False)
        assert Path(path).exists()

    def test_filename_pattern(self, sample_report: DiagnosticReport, tmp_path: Path):
        path = save_json_report(sample_report, str(tmp_path), sanitize=False)
        name = Path(path).name
        assert name.startswith("vpn_diag_")
        assert name.endswith(".json")


# ── Markdown report ───────────────────────────────────────────────────


class TestGenerateMarkdownReport:
    """generate_markdown_report produces expected Markdown sections."""

    def test_contains_title(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "# VPN Connectivity Diagnostics Report" in md

    def test_contains_executive_summary(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "## Executive Summary" in md

    def test_contains_detailed_results(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "## Detailed Results" in md

    def test_contains_analysis_section(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "## Analysis" in md

    def test_contains_recommendations_section(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "## Recommendations" in md

    def test_contains_system_info(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "## System Information" in md

    def test_contains_status_icons(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "\u2705" in md  # PASS icon
        assert "\u274c" in md  # FAIL icon
        assert "\u26a0" in md  # WARN icon (start of the emoji)

    def test_contains_check_names(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "connectivity" in md
        assert "vpn_ports" in md
        assert "firewall" in md

    def test_contains_hostname(self, sample_report: DiagnosticReport):
        md = generate_markdown_report(sample_report, sanitize=False)
        assert "testhost" in md


class TestSaveMarkdownReport:
    """save_markdown_report writes a file and returns the path."""

    def test_creates_file(self, sample_report: DiagnosticReport, tmp_path: Path):
        path = save_markdown_report(sample_report, str(tmp_path), sanitize=False)
        assert Path(path).exists()

    def test_file_contains_markdown(self, sample_report: DiagnosticReport, tmp_path: Path):
        path = save_markdown_report(sample_report, str(tmp_path), sanitize=False)
        content = Path(path).read_text(encoding="utf-8")
        assert content.startswith("# VPN Connectivity Diagnostics Report")

    def test_filename_pattern(self, sample_report: DiagnosticReport, tmp_path: Path):
        path = save_markdown_report(sample_report, str(tmp_path), sanitize=False)
        name = Path(path).name
        assert name.startswith("vpn_diag_")
        assert name.endswith(".md")
