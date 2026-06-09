"""Tests for the CLI entry point.

Tests are structured to match the actual vpndiag.cli API:
- build_parser() returns an argparse.ArgumentParser
- main() accepts an optional argv list and returns an int exit code
- Checks are dispatched via _CHECK_MODULES (dynamic imports)
"""

from __future__ import annotations

import json
import sys
from unittest.mock import patch, MagicMock

import pytest

from vpndiag.reporting.models import CheckResult, CheckStatus


# -- helpers -----------------------------------------------------------------


def _stub_checks() -> list[CheckResult]:
    """Return a minimal list of check results for mocking."""
    return [
        CheckResult(
            name="connectivity",
            status=CheckStatus.PASS,
            message="OK",
            timestamp="2024-01-01T00:00:00Z",
        ),
    ]


def _stub_checks_with_failure() -> list[CheckResult]:
    """Return check results that include a FAIL."""
    return [
        CheckResult(
            name="connectivity",
            status=CheckStatus.PASS,
            message="OK",
            timestamp="2024-01-01T00:00:00Z",
        ),
        CheckResult(
            name="vpn_ports",
            status=CheckStatus.FAIL,
            message="Port blocked",
            timestamp="2024-01-01T00:00:01Z",
        ),
    ]


# -- argument parsing --------------------------------------------------------


class TestArgumentParsing:
    """CLI argument flags are parsed correctly."""

    def test_default_format_is_markdown(self):
        from vpndiag.cli import build_parser

        parser = build_parser()
        args = parser.parse_args([])
        assert args.format == "markdown"

    def test_format_markdown(self):
        from vpndiag.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["--format", "markdown"])
        assert args.format == "markdown"

    def test_format_json(self):
        from vpndiag.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["--format", "json"])
        assert args.format == "json"

    def test_output_dir_flag(self):
        from vpndiag.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["--output-dir", "/tmp/reports"])
        assert args.output_dir == "/tmp/reports"

    def test_no_sanitize_flag(self):
        from vpndiag.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["--no-sanitize"])
        assert args.no_sanitize is True

    def test_sanitize_default(self):
        from vpndiag.cli import build_parser

        parser = build_parser()
        args = parser.parse_args([])
        assert args.no_sanitize is False


# -- main() execution -------------------------------------------------------


def _mock_runner(results):
    """Return a callable that returns the given results list."""
    def runner():
        return results
    return runner


class TestMainExecution:
    """main() orchestrates checks and produces output."""

    @patch("vpndiag.cli._import_check_runner")
    def test_main_runs_without_error(self, mock_import, capsys):
        mock_import.return_value = _mock_runner(_stub_checks())
        from vpndiag.cli import main

        exit_code = main(["--format", "json"])
        assert exit_code == 0

    @patch("vpndiag.cli._import_check_runner")
    def test_json_output(self, mock_import, capsys):
        mock_import.return_value = _mock_runner(_stub_checks())
        from vpndiag.cli import main

        main(["--format", "json"])
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert isinstance(data, dict)

    @patch("vpndiag.cli._import_check_runner")
    def test_markdown_output(self, mock_import, capsys):
        mock_import.return_value = _mock_runner(_stub_checks())
        from vpndiag.cli import main

        main(["--format", "markdown"])
        captured = capsys.readouterr()
        assert "# VPN Connectivity Diagnostics Report" in captured.out


# -- exit codes --------------------------------------------------------------


class TestExitCodes:
    """Exit code 0 when clean, 1 when issues are found."""

    @patch("vpndiag.cli._import_check_runner")
    def test_clean_exit_code_zero(self, mock_import):
        mock_import.return_value = _mock_runner(_stub_checks())
        from vpndiag.cli import main

        exit_code = main(["--format", "json"])
        assert exit_code == 0

    @patch("vpndiag.cli._import_check_runner")
    def test_failure_exit_code_one(self, mock_import):
        mock_import.return_value = _mock_runner(_stub_checks_with_failure())
        from vpndiag.cli import main

        exit_code = main(["--format", "json"])
        assert exit_code == 1
