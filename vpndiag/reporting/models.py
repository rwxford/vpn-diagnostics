"""Data models for diagnostic checks and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class CheckStatus(Enum):
    """Outcome of a single diagnostic check."""

    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


@dataclass
class CheckResult:
    """Result of one diagnostic check."""

    name: str
    status: CheckStatus
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""

        return {
            "name": self.name,
            "status": self.status.value,
            "message": self.message,
            "details": self.details,
            "timestamp": self.timestamp,
        }


@dataclass
class DiagnosticReport:
    """Aggregated diagnostic report containing all check results."""

    timestamp: str
    hostname: str
    os_version: str
    checks: list[CheckResult] = field(default_factory=list)
    analysis: dict[str, Any] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary."""

        return {
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "os_version": self.os_version,
            "checks": [c.to_dict() for c in self.checks],
            "analysis": self.analysis,
            "recommendations": list(self.recommendations),
        }


def make_check(
    name: str,
    status: CheckStatus,
    message: str,
    **details: Any,
) -> CheckResult:
    """Create a :class:`CheckResult` with *timestamp* auto-filled to now (UTC).

    Keyword arguments are forwarded to the *details* dict.
    """

    return CheckResult(
        name=name,
        status=status,
        message=message,
        details=details if details else {},
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
