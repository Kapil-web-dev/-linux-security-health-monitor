"""Metadata-only file permission audit for critical system and ~/.ssh paths.

Uses ``os.stat()`` only — never opens or reads ``/etc/shadow``, ``/etc/sudoers``,
or SSH private keys.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import current_uid


_OVERFLOW_UID = 65534
UID_MAP_PATH = Path("/proc/self/uid_map")


def _uid0_mapped(uid_map_path: Path = UID_MAP_PATH) -> bool:
    """Return True unless /proc/self/uid_map shows UID 0 is unmapped (user namespace)."""
    try:
        text = uid_map_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True
    for raw_line in text.splitlines():
        fields = raw_line.split()
        if len(fields) < 3:
            continue
        try:
            inside_start = int(fields[0])
            count = int(fields[2])
        except ValueError:
            continue
        if inside_start == 0 and count >= 1:
            return True
    return False


@dataclass(frozen=True)
class PermissionPolicy:
    label: str
    path: Path
    require_owner_uid: int | None
    forbid_group_write: bool
    forbid_other_read: bool
    forbid_other_write: bool


def _check_stat(
    policy: PermissionPolicy,
    stat_fn: Callable[[Path], os.stat_result],
    uid0_is_mapped: bool = True,
) -> tuple[str | None, dict[str, object] | None]:
    try:
        info = stat_fn(policy.path)
    except FileNotFoundError:
        return None, None
    except PermissionError:
        return None, {"label": policy.label, "path": str(policy.path), "state": "unreadable_stat"}
    except OSError:
        return None, None

    mode = stat.S_IMODE(info.st_mode)
    problems: list[str] = []
    if policy.require_owner_uid is not None and info.st_uid != policy.require_owner_uid:
        if not (
            policy.require_owner_uid == 0
            and not uid0_is_mapped
            and info.st_uid == _OVERFLOW_UID
        ):
            problems.append(f"owner UID is {info.st_uid} (expected {policy.require_owner_uid})")
    if policy.forbid_group_write and (mode & stat.S_IWGRP):
        problems.append(f"group-writable ({mode:04o})")
    if policy.forbid_other_read and (mode & stat.S_IROTH):
        problems.append(f"world-readable ({mode:04o})")
    if policy.forbid_other_write and (mode & stat.S_IWOTH):
        problems.append(f"world-writable ({mode:04o})")

    record = {
        "label": policy.label,
        "path": str(policy.path),
        "mode": f"{mode:04o}",
        "uid": info.st_uid,
        "issues": problems,
    }
    if problems:
        return f"{policy.path}: {', '.join(problems)}", record
    return None, record


def check_file_permissions(
    home_dir: Path | None = None,
    uid: int | None = None,
    stat_fn: Callable[[Path], os.stat_result] = os.stat,
    uid_map_path: Path = UID_MAP_PATH,
) -> CheckResult:
    """Audit permissions of core system files and current user's ~/.ssh directory."""
    current_home = home_dir or Path.home()
    current_uid_val = current_uid() if uid is None else uid
    uid0_is_mapped = _uid0_mapped(uid_map_path)

    policies: list[PermissionPolicy] = [
        PermissionPolicy("/etc/passwd", Path("/etc/passwd"), 0, False, False, True),
        PermissionPolicy("/etc/group", Path("/etc/group"), 0, False, False, True),
        PermissionPolicy("/etc/shadow", Path("/etc/shadow"), 0, False, True, True),
        PermissionPolicy("/etc/gshadow", Path("/etc/gshadow"), 0, False, True, True),
        PermissionPolicy("/etc/sudoers", Path("/etc/sudoers"), 0, True, True, True),
        PermissionPolicy("~/.ssh directory", current_home / ".ssh", current_uid_val, True, True, True),
        PermissionPolicy(
            "~/.ssh/authorized_keys",
            current_home / ".ssh" / "authorized_keys",
            current_uid_val,
            True,
            False,
            True,
        ),
    ]

    # Add common private key filenames without reading file contents.
    ssh_dir = current_home / ".ssh"
    for key_name in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"):
        policies.append(
            PermissionPolicy(
                f"~/.ssh/{key_name}",
                ssh_dir / key_name,
                current_uid_val,
                True,
                True,
                True,
            )
        )

    limitations = [
        "Only file metadata (permissions and owner UID via os.stat) was inspected; "
        "/etc/shadow, /etc/sudoers, and SSH keys were never opened or read.",
    ]
    if not uid0_is_mapped:
        limitations.append(
            "Running inside a user namespace without UID 0 mapped; host root-owned "
            "files appear as overflow UID 65534 and cannot be distinguished from "
            "nobody ownership."
        )

    checked: list[dict[str, object]] = []
    findings: list[str] = []
    for policy in policies:
        issue, record = _check_stat(policy, stat_fn, uid0_is_mapped=uid0_is_mapped)
        if record is not None:
            checked.append(record)
        if issue is not None:
            findings.append(issue)

    details = {"checked_files": checked, "issue_count": len(findings)}

    if not checked:
        return CheckResult(
            name="Sensitive file permissions",
            status=Status.UNKNOWN,
            finding="No target system or SSH files could be stat-checked.",
            explanation="File metadata was unavailable for the audited paths.",
            limitations=limitations,
            details=details,
        )

    if findings:
        return CheckResult(
            name="Sensitive file permissions",
            status=Status.ATTENTION,
            finding=f"{len(findings)} permission issue(s) found: {'; '.join(findings[:4])}.",
            explanation=(
                "Overly permissive permissions on account databases, sudoers, or "
                "~/.ssh files can allow unauthorized users to read keys or escalate privileges."
            ),
            limitations=limitations,
            recommendations=[
                "Tighten flagged permissions (for example, chmod 700 ~/.ssh and chmod 600 ~/.ssh/id_*)."
            ],
            details=details,
        )

    return CheckResult(
        name="Sensitive file permissions",
        status=Status.OK,
        finding=f"All {len(checked)} checked system and ~/.ssh paths have safe ownership and permissions.",
        explanation=(
            "Account files are not world-writable, shadow files are not world-readable, "
            "and checked ~/.ssh paths are protected from other users."
        ),
        limitations=limitations,
        details=details,
    )
