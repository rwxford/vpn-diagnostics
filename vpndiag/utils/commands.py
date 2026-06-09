"""Safe subprocess wrappers for running system commands."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field


@dataclass
class CommandResult:
    """Result of a subprocess invocation.

    Every execution path produces a CommandResult rather than raising
    an exception, so callers can always inspect the outcome.
    """

    stdout: str = ""
    stderr: str = ""
    returncode: int = -1
    timed_out: bool = False
    command: list[str] = field(default_factory=list)


def run_command(
    cmd: list[str],
    timeout: int = 10,
    require_sudo: bool = False,
) -> CommandResult:
    """Run *cmd* as a subprocess and return a :class:`CommandResult`.

    Parameters
    ----------
    cmd:
        The command and its arguments.
    timeout:
        Maximum wall-clock seconds before the process is killed.
    require_sudo:
        If ``True``, ``sudo`` is prepended to *cmd* when the current
        process is not running as root.

    Returns
    -------
    CommandResult
        Always returned; exceptions are caught and encoded in the
        *stderr* / *returncode* fields.
    """

    if not cmd:
        return CommandResult(
            stderr="Empty command provided.",
            returncode=-1,
            command=cmd,
        )

    executable = cmd[0]

    # Verify the binary exists on PATH (skip check for builtins invoked
    # through an absolute path or when the caller already supplies one).
    if not executable.startswith("/") and shutil.which(executable) is None:
        return CommandResult(
            stderr=f"Binary not found: {executable}",
            returncode=127,
            command=cmd,
        )

    if require_sudo:
        import os

        if os.geteuid() != 0:
            cmd = ["sudo"] + cmd

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CommandResult(
            stdout=proc.stdout,
            stderr=proc.stderr,
            returncode=proc.returncode,
            timed_out=False,
            command=cmd,
        )

    except subprocess.TimeoutExpired:
        return CommandResult(
            stderr=f"Command timed out after {timeout}s.",
            returncode=-1,
            timed_out=True,
            command=cmd,
        )

    except PermissionError as exc:
        return CommandResult(
            stderr=f"Permission error: {exc}",
            returncode=126,
            command=cmd,
        )

    except OSError as exc:
        return CommandResult(
            stderr=f"OS error: {exc}",
            returncode=-1,
            command=cmd,
        )
