"""Tests for vpndiag.utils.commands — subprocess wrapper."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from vpndiag.utils.commands import CommandResult, run_command


# ── CommandResult dataclass ────────────────────────────────────────────


class TestCommandResult:
    """Verify CommandResult fields and defaults."""

    def test_default_values(self):
        result = CommandResult()
        assert result.stdout == ""
        assert result.stderr == ""
        assert result.returncode == -1
        assert result.timed_out is False
        assert result.command == []

    def test_custom_values(self):
        result = CommandResult(
            stdout="out",
            stderr="err",
            returncode=0,
            timed_out=False,
            command=["echo", "hi"],
        )
        assert result.stdout == "out"
        assert result.stderr == "err"
        assert result.returncode == 0
        assert result.command == ["echo", "hi"]


# ── run_command ────────────────────────────────────────────────────────


class TestRunCommandSuccess:
    """Successful command execution."""

    def test_echo(self):
        result = run_command(["echo", "hello"])
        assert result.returncode == 0
        assert result.stdout.strip() == "hello"
        assert result.timed_out is False

    def test_command_is_recorded(self):
        result = run_command(["echo", "test"])
        assert result.command == ["echo", "test"]


class TestRunCommandFailure:
    """Failing commands produce a non-zero return code."""

    def test_false_command(self):
        result = run_command(["false"])
        assert result.returncode != 0
        assert result.timed_out is False


class TestRunCommandNotFound:
    """Non-existent binaries produce returncode 127."""

    def test_nonexistent_binary(self):
        result = run_command(["__nonexistent_binary_xyz__"])
        assert result.returncode == 127
        assert "not found" in result.stderr.lower()

    def test_command_field_preserved(self):
        cmd = ["__nonexistent_binary_xyz__"]
        result = run_command(cmd)
        assert result.command == cmd


class TestRunCommandTimeout:
    """Commands that exceed the timeout are killed."""

    def test_timeout(self):
        result = run_command(["sleep", "30"], timeout=1)
        assert result.timed_out is True
        assert result.returncode == -1
        assert "timed out" in result.stderr.lower()


class TestRunCommandEmptyInput:
    """An empty command list returns an error result immediately."""

    def test_empty_list(self):
        result = run_command([])
        assert result.returncode == -1
        assert "empty" in result.stderr.lower()
