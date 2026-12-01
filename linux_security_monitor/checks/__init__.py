"""Check functions for Linux Security Health Monitor.

Each check returns a :class:`CheckResult` and must not raise for ordinary
system problems. The orchestrator adds one extra safety net around each check
so a single unexpected failure cannot stop the rest of the report.
"""

from __future__ import annotations

import platform
from typing import Callable

from ..models import CheckResult, CheckSettings, Status
from ..system import CommandResult, Distribution
from . import (
    admins,
    disk,
    firewall,
    logins,
    mac,
    path_hygiene,
    permissions,
    ports,
    services,
    ssh,
    ssh_config,
    sudo_policy,
    sysctl_hardening,
    updates,
)

# The order used in reports.
CHECK_ORDER = (
    "Disk space",
    "Firewall",
    "Automatic security updates",
    "Mandatory access control",
    "System services health",
    "Administrator accounts",
    "Sudoers privilege policy",
    "PATH & account hygiene",
    "Sensitive file permissions",
    "SSH server",
    "SSH hardening config",
    "Listening network ports",
    "Kernel & sysctl hardening",
    "Failed logins",
)


def _non_linux_na(name: str, os_name: str) -> CheckResult:
    return CheckResult(
        name=name,
        status=Status.NOT_APPLICABLE,
        finding=f"This Linux-specific check is not applicable on {os_name}.",
        explanation=(
            f"Detected operating system: {os_name}. Run this tool on Linux or inside "
            "WSL to audit Linux kernel, firewall, SSH, and account controls."
        ),
        limitations=[f"Skipped Linux-only check on {os_name}."],
    )


def run_all_checks(
    distro: Distribution,
    settings: CheckSettings,
    runner: Callable[..., CommandResult] | None = None,
) -> list[CheckResult]:
    """Run every check, converting unexpected exceptions into Unknown results."""
    os_name = platform.system() or "Unknown OS"
    if os_name != "Linux":
        results: list[CheckResult] = []
        for name in CHECK_ORDER:
            if name == "Disk space":
                results.append(disk.check_disk(settings))
            else:
                results.append(_non_linux_na(name, os_name))
        return results

    priv = settings.use_sudo
    checks = [
        ("Disk space", lambda: disk.check_disk(settings)),
        ("Firewall", lambda: firewall.check_firewall(runner=runner)),
        ("Automatic security updates", lambda: updates.check_updates(distro, runner=runner)),
        ("Mandatory access control", lambda: mac.check_mac(runner=runner, privileged=priv)),
        ("System services health", lambda: services.check_failed_services(runner=runner)),
        ("Administrator accounts", lambda: admins.check_admins()),
        ("Sudoers privilege policy", lambda: sudo_policy.check_sudo_policy(runner=runner, privileged=priv)),
        ("PATH & account hygiene", lambda: path_hygiene.check_privilege_hygiene()),
        ("Sensitive file permissions", lambda: permissions.check_file_permissions()),
        ("SSH server", lambda: ssh.check_ssh(runner=runner)),
        ("SSH hardening config", lambda: ssh_config.check_ssh_config(runner=runner, privileged=priv)),
        ("Listening network ports", lambda: ports.check_listening_ports(runner=runner, privileged=priv)),
        ("Kernel & sysctl hardening", lambda: sysctl_hardening.check_sysctl_hardening()),
        ("Failed logins", lambda: logins.check_failed_logins(settings, runner=runner)),
    ]

    results: list[CheckResult] = []
    for name, check in checks:
        try:
            results.append(check())
        except Exception as exc:  # defensive boundary for a beginner-friendly tool
            results.append(
                CheckResult(
                    name=name,
                    status=Status.UNKNOWN,
                    finding="The check could not be completed.",
                    explanation=(
                        "An unexpected problem occurred inside this check. "
                        "Other checks in the report are unaffected."
                    ),
                    limitations=[f"Internal error type: {type(exc).__name__}"],
                )
            )
    return results
