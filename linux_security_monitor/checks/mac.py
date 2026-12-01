"""Mandatory Access Control (AppArmor / SELinux) status check.

Uses read-only kernel sysfs files and read-only status commands without sudo.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import CommandResult, is_root, read_small_text, run_command

APPARMOR_ENABLED_PATH = Path("/sys/module/apparmor/parameters/enabled")
SELINUX_ENFORCE_PATH = Path("/sys/fs/selinux/enforce")


def _observe_apparmor(
    runner: Callable[..., CommandResult],
    reader: Callable[[Path], tuple[str | None, str | None]],
) -> tuple[str, str]:
    text, _ = reader(APPARMOR_ENABLED_PATH)
    if text is not None:
        val = text.strip().upper()
        if val in {"Y", "1", "YES", "TRUE"}:
            return "enforcing", "AppArmor kernel module is enabled"
        if val in {"N", "0", "NO", "FALSE"}:
            return "disabled", "AppArmor kernel module is disabled"

    res = runner(["aa-status", "--enabled"])
    if res.found and res.error is None:
        if res.returncode == 0:
            return "enforcing", "aa-status reports AppArmor is enabled"
        if res.returncode in {1, 2, 3, 4}:
            return "disabled", f"aa-status exited with code {res.returncode}"
    return "unavailable", "AppArmor status not detected"


def _observe_selinux(
    runner: Callable[..., CommandResult],
    reader: Callable[[Path], tuple[str | None, str | None]],
) -> tuple[str, str]:
    text, _ = reader(SELINUX_ENFORCE_PATH)
    if text is not None:
        val = text.strip()
        if val == "1":
            return "enforcing", "SELinux kernel state is enforcing"
        if val == "0":
            return "permissive", "SELinux kernel state is permissive"

    res = runner(["getenforce"])
    if res.found and res.error is None and res.returncode == 0:
        state = res.stdout.strip().lower()
        if state in {"enforcing", "permissive", "disabled"}:
            return state, f"getenforce reports {state}"
    return "unavailable", "SELinux status not detected"


def _apparmor_profile_counts(
    runner: Callable[..., CommandResult],
) -> dict[str, int] | None:
    res = runner(["aa-status"])
    if not (res.found and res.error is None and res.returncode == 0):
        return None
    counts: dict[str, int] = {}
    for key, pattern in (
        ("loaded", r"(\d+)\s+profiles are loaded"),
        ("enforce", r"(\d+)\s+profiles are in enforce mode"),
        ("complain", r"(\d+)\s+profiles are in complain mode"),
    ):
        match = re.search(pattern, res.stdout)
        if match:
            counts[key] = int(match.group(1))
    return counts or None


def check_mac(
    runner: Callable[..., CommandResult] | None = None,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
    privileged: bool = False,
) -> CheckResult:
    """Check whether AppArmor or SELinux Mandatory Access Control is active."""
    runner = runner or run_command
    use_priv = privileged or is_root()
    apparmor_state, apparmor_detail = _observe_apparmor(runner, reader)
    selinux_state, selinux_detail = _observe_selinux(runner, reader)

    limitations = [
        "This check detects whether AppArmor or SELinux is enabled at the "
        "kernel/service level. It does not audit individual confinement profiles "
        "or policy booleans.",
    ]
    if not use_priv:
        limitations.append(
            "Detailed profile counts via aa-status often require root privileges; "
            "use --use-sudo or sudo for profile counts."
        )
    details: dict[str, object] = {
        "apparmor": {"state": apparmor_state, "detail": apparmor_detail},
        "selinux": {"state": selinux_state, "detail": selinux_detail},
    }

    if apparmor_state == "enforcing" or selinux_state == "enforcing":
        active = []
        if apparmor_state == "enforcing":
            label = "AppArmor"
            if use_priv:
                counts = _apparmor_profile_counts(runner)
                if counts:
                    details["apparmor_profiles"] = counts
                    label = (
                        f"AppArmor ({counts.get('enforce', 0)} enforce, "
                        f"{counts.get('complain', 0)} complain)"
                    )
            active.append(label)
        if selinux_state == "enforcing":
            active.append("SELinux (enforcing)")
        return CheckResult(
            name="Mandatory access control",
            status=Status.OK,
            finding=f"Mandatory Access Control is active ({', '.join(active)}).",
            explanation=(
                "AppArmor or SELinux limits what individual programs and services "
                "can access even if a service has a bug or is misconfigured."
            ),
            limitations=limitations,
            details=details,
        )

    if selinux_state == "permissive":
        return CheckResult(
            name="Mandatory access control",
            status=Status.ATTENTION,
            finding="SELinux is installed in permissive mode (logging only, not blocking).",
            explanation=(
                "In permissive mode, policy violations are logged but not blocked. "
                "Enforcing mode provides stronger containment."
            ),
            limitations=limitations,
            recommendations=[
                "Review SELinux denials and switch to enforcing mode if appropriate for your distribution."
            ],
            details=details,
        )

    if apparmor_state == "disabled" or selinux_state == "disabled":
        return CheckResult(
            name="Mandatory access control",
            status=Status.ATTENTION,
            finding="No active Mandatory Access Control (AppArmor/SELinux) was detected.",
            explanation=(
                "AppArmor and SELinux appear disabled or inactive. Without MAC, "
                "programs run only under standard Unix user/group permissions."
            ),
            limitations=limitations,
            recommendations=[
                "Enable AppArmor (Debian/Ubuntu/Kali) or SELinux (Fedora/RHEL) if supported by your kernel and workflow."
            ],
            details=details,
        )

    return CheckResult(
        name="Mandatory access control",
        status=Status.UNKNOWN,
        finding="AppArmor/SELinux state could not be determined.",
        explanation=(
            "Neither sysfs MAC indicators nor aa-status/getenforce returned a "
            "clear state. Containers and custom kernels often omit MAC interfaces."
        ),
        limitations=limitations,
        details=details,
    )
