"""SSH server presence and service state.

This only reads the standard executable lookup and asks the service manager
whether ssh/sshd is active. It never reads sshd_config, changes the service, or
attempts a network login.
"""

from __future__ import annotations

from typing import Callable

from ..models import CheckResult, Status
from ..system import (
    CommandResult,
    find_command,
    is_systemd_unavailable_output,
    run_command,
)

SSH_UNITS = ("ssh", "sshd")
SSH_EXECUTABLE = "sshd"


def _first_line(text: str) -> str:
    return text.strip().splitlines()[0].strip().lower() if text.strip() else ""


def _query_unit(
    unit: str, runner: Callable[..., CommandResult]
) -> tuple[str, str | None]:
    result = runner(["systemctl", "is-active", unit])
    if not result.found:
        return "unavailable", None
    if result.error:
        return "unknown", result.error
    if result.returncode != 0 and is_systemd_unavailable_output(result.output):
        return "unavailable", None
    state = _first_line(result.output)
    if state in {"active", "reloading", "activating"}:
        return "active", None
    if state in {"inactive", "failed", "deactivating"}:
        return "inactive", None
    return "unknown", f"{unit} returned an unrecognised state"


def _query_sshd_process(
    runner: Callable[..., CommandResult],
) -> tuple[str, str | None]:
    result = runner(["pgrep", "-x", "sshd"])
    if not result.found:
        return "unavailable", None
    if result.error:
        return "unknown", result.error
    if result.returncode == 0 and result.stdout.strip():
        return "active", None
    if result.returncode == 1:
        return "inactive", None
    return "unknown", "pgrep could not determine whether sshd is running"


def check_ssh(
    runner: Callable[..., CommandResult] | None = None,
    finder: Callable[[str], str | None] = find_command,
) -> CheckResult:
    """Report whether an OpenSSH server is installed and currently active."""
    runner = runner or run_command
    limitations = [
        "This check looks for the standard OpenSSH server executable named "
        "sshd. A server installed in an unusual location or a different SSH "
        "implementation may be missed.",
        "It does not read /etc/ssh/sshd_config and does not assess passwords, "
        "keys, root login, ciphers, or other authentication policy.",
        "It does not connect to the network or attempt a login.",
    ]

    executable = finder(SSH_EXECUTABLE)
    if not executable:
        return CheckResult(
            name="SSH server",
            status=Status.NOT_APPLICABLE,
            finding="The OpenSSH server does not appear to be installed.",
            explanation=(
                "No standard sshd executable was found, so there is no local SSH "
                "server service to assess. This does not mean the computer "
                "cannot use an SSH client."
            ),
            limitations=limitations,
            details={"installed": False, "executable": None},
        )

    unit_states: dict[str, str] = {}
    unit_errors: list[str] = []
    for unit in SSH_UNITS:
        state, error = _query_unit(unit, runner)
        unit_states[unit] = state
        if error:
            unit_errors.append(f"{unit}: {error}")

    active_units = [unit for unit, state in unit_states.items() if state == "active"]
    process_state, process_error = _query_sshd_process(runner)
    systemd_available = any(
        state != "unavailable" for state in unit_states.values()
    )

    details = {
        "installed": True,
        "executable": executable,
        "units": unit_states,
        "process": process_state,
    }

    if active_units or process_state == "active":
        unit_text = ", ".join(active_units) if active_units else "none"
        how = f"systemd unit(s): {unit_text}" if active_units else "a running sshd process"
        return CheckResult(
            name="SSH server",
            status=Status.OK,
            finding=f"The SSH server is installed and active ({how}).",
            explanation=(
                "An SSH daemon appears to be running and may accept remote "
                "connections if the network path and firewall allow it. This is "
                "not automatically a problem; the next step is to review SSH "
                "policy separately."
            ),
            limitations=limitations,
            details=details,
        )

    if process_state == "inactive" and systemd_available and not unit_errors:
        return CheckResult(
            name="SSH server",
            status=Status.OK,
            finding="The SSH server is installed but its service is not active.",
            explanation=(
                "The standard ssh/sshd units are not active and no sshd process "
                "was found. An installed but stopped server exposes less remote "
                "attack surface, although it could be started later."
            ),
            limitations=limitations,
            details=details,
        )

    if process_state == "inactive" and not systemd_available:
        return CheckResult(
            name="SSH server",
            status=Status.OK,
            finding="The SSH server is installed but no running sshd process was found.",
            explanation=(
                "No service manager was available to query, but pgrep found no "
                "running sshd process. The server may still be configured to "
                "start at boot, which this check cannot confirm."
            ),
            limitations=[
                "systemd was unavailable, so boot-time service state is unknown.",
                *limitations,
            ],
            details=details,
        )

    if process_state == "unavailable" and systemd_available and not unit_errors:
        return CheckResult(
            name="SSH server",
            status=Status.OK,
            finding="The SSH server is installed but its service is not active.",
            explanation=(
                "The queried systemd units reported inactive state. pgrep was not "
                "available as a second confirmation."
            ),
            limitations=limitations,
            details=details,
        )

    reasons = []
    if unit_errors:
        reasons.extend(unit_errors)
    if process_error:
        reasons.append(process_error)

    return CheckResult(
        name="SSH server",
        status=Status.UNKNOWN,
        finding="The SSH server is installed, but its service state is unclear.",
        explanation=(
            "The program could not obtain a reliable active/inactive answer from "
            "the available service tools. This is often a permissions or "
            "service-manager limitation, and it does not by itself mean SSH is "
            "misconfigured."
        ),
        limitations=[*reasons, *limitations],
        details=details,
    )
