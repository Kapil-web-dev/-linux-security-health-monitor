"""Small data classes shared by the checks and report writers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    """The four result states used throughout the project."""

    OK = "OK"
    ATTENTION = "Needs attention"
    UNKNOWN = "Unknown"
    NOT_APPLICABLE = "Not applicable"

    @property
    def slug(self) -> str:
        """A CSS-friendly name for this status."""
        return {
            Status.OK: "ok",
            Status.ATTENTION: "attention",
            Status.UNKNOWN: "unknown",
            Status.NOT_APPLICABLE: "not-applicable",
        }[self]


@dataclass
class CheckResult:
    """The result of one check.

    ``finding`` is the short answer. ``explanation`` says why it matters and
    what the result means. ``limitations`` lists what could not be checked, so
    a result is never presented as more certain than it is.
    """

    name: str
    status: Status
    finding: str
    explanation: str
    limitations: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation of this result."""
        return {
            "name": self.name,
            "status": self.status.value,
            "finding": self.finding,
            "explanation": self.explanation,
            "limitations": list(self.limitations),
            "recommendations": list(self.recommendations),
            "details": self.details,
        }


@dataclass(frozen=True)
class CheckSettings:
    """User-configurable thresholds.

    The defaults are deliberately cautious and can all be changed from the
    command line.
    """

    min_free_percent: float = 15.0
    failed_login_hours: float = 24.0
    failed_login_threshold: int = 10
    use_sudo: bool = False
