"""Failed systemd service units check (read-only).

Uses ``systemctl --failed --no-legend --plain`` to spot broken daemons such as
firewalls, logging, or security agents. Reports Not applicable if systemd is
not PID 1 on the host.
"""

from __future__ import annotations

from typing import Callable

from ..models import CheckResult, Status
from ..system import CommandResult, is_systemd_unavailable_output, run_command


def parse_failed_units(text: str) -> list[str]:
    """Extract unit names from ``systemctl --failed --no-legend --plain``."""
    units: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        fields = line.split()
        if fields:
            units.append(fields[0])
    return units


def check_failed_services(
    runner: Callable[..., CommandResult] | None = None,
) -> CheckResult:
    """Check whether systemd reports any failed system units."""
    runner = runner or run_command
    limitations = [
        "Only systemd system-level units are queried. User units or non-systemd "
        "init scripts are outside this check.",
    ]

    result = runner(["systemctl", "--failed", "--no-legend", "--plain"])
    if not result.found:
        return CheckResult(
            name="System services health",
            status=Status.NOT_APPLICABLE,
            finding="systemctl is not installed; systemd unit check skipped.",
            explanation="This system does not appear to use systemd.",
            limitations=limitations,
        )

    if result.returncode != 0 and is_systemd_unavailable_output(result.output):
        return CheckResult(
            name="System services health",
            status=Status.NOT_APPLICABLE,
            finding="systemd is not running as init (PID 1); failed-unit check skipped.",
            explanation=(
                "Containers and non-systemd environments do not run a system "
                "systemd daemon to query."
            ),
            limitations=limitations,
        )

    if result.error or result.returncode != 0:
        return CheckResult(
            name="System services health",
            status=Status.UNKNOWN,
            finding="Could not query failed systemd units.",
            explanation="systemctl returned an unexpected error while listing failed units.",
            limitations=[result.error or result.output or f"Exit status {result.returncode}", *limitations],
        )

    failed = parse_failed_units(result.stdout)
    details = {"failed_units": failed, "failed_count": len(failed)}

    if failed:
        shown = ", ".join(failed[:6])
        if len(failed) > 6:
            shown += f", and {len(failed) - 6} more"
        return CheckResult(
            name="System services health",
            status=Status.ATTENTION,
            finding=f"{len(failed)} failed systemd unit(s) detected: {shown}.",
            explanation=(
                "Failed system services can leave logging, firewalling, updates, "
                "or security daemons inactive without obvious symptoms."
            ),
            limitations=limitations,
            recommendations=[
                "Inspect failed units with 'systemctl status <unit>' and 'journalctl -u <unit>'."
            ],
            details=details,
        )

    return CheckResult(
        name="System services health",
        status=Status.OK,
        finding="No failed systemd units were reported.",
        explanation="All tracked systemd units are in a non-failed state.",
        limitations=limitations,
        details=details,
    )
