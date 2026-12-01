"""PATH directory hygiene and local /etc/passwd account-integrity audit.

Checks that the current user's ``PATH`` contains no empty/relative ``.`` entry
or world-writable directory without the sticky bit, and verifies ``/etc/passwd``
has no unexpected extra UID 0 accounts or empty password markers (field 2 == '').
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import read_small_text

PASSWD_FILE = Path("/etc/passwd")


def inspect_path_entries(
    path_env: str,
    stat_fn: Callable[[Path], os.stat_result] = os.stat,
) -> list[str]:
    """Return plain-language warnings for risky directories in PATH."""
    issues: list[str] = []
    seen: set[str] = set()
    for raw_entry in path_env.split(os.pathsep):
        if raw_entry == "" or raw_entry == ".":
            issues.append("PATH contains current directory ('.' or empty entry)")
            continue
        if raw_entry in seen:
            continue
        seen.add(raw_entry)
        entry_path = Path(raw_entry)
        try:
            info = stat_fn(entry_path)
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        mode = stat.S_IMODE(info.st_mode)
        # World-writable directory without sticky bit lets any user replace binaries.
        if (mode & stat.S_IWOTH) and not (mode & stat.S_ISVTX):
            issues.append(f"world-writable PATH directory without sticky bit: {raw_entry} ({mode:04o})")
    return issues


def inspect_passwd_hygiene(text: str) -> tuple[list[str], list[str]]:
    """Return (extra_uid0_accounts, empty_password_field_accounts)."""
    extra_uid0: list[str] = []
    empty_pw: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 3:
            continue
        username, pw_marker, uid_str = fields[0], fields[1], fields[2]
        try:
            uid = int(uid_str)
        except ValueError:
            continue
        if uid == 0 and username != "root":
            extra_uid0.append(username)
        if pw_marker == "":
            empty_pw.append(username)
    return extra_uid0, empty_pw


def check_privilege_hygiene(
    path_env: str | None = None,
    passwd_path: Path = PASSWD_FILE,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
    stat_fn: Callable[[Path], os.stat_result] = os.stat,
) -> CheckResult:
    """Audit PATH safety and /etc/passwd UID-0 / empty-password markers."""
    current_path = os.environ.get("PATH", "") if path_env is None else path_env
    path_issues = inspect_path_entries(current_path, stat_fn=stat_fn)

    passwd_text, passwd_err = reader(passwd_path)
    extra_uid0: list[str] = []
    empty_pw: list[str] = []
    if passwd_text is not None:
        extra_uid0, empty_pw = inspect_passwd_hygiene(passwd_text)

    limitations = [
        "Only the current shell PATH and local /etc/passwd markers were checked; "
        "/etc/shadow password strength and sudoers rules are not inspected.",
    ]
    if passwd_text is None:
        limitations.append(f"Could not read {passwd_path}: {passwd_err or 'unreadable'}.")

    issues: list[str] = list(path_issues)
    recommendations: list[str] = []
    if path_issues:
        recommendations.append("Remove '.'/empty entries and fix world-writable directories in your PATH.")
    if extra_uid0:
        issues.append(f"non-root UID 0 account(s) in /etc/passwd: {', '.join(extra_uid0)}")
        recommendations.append("Investigate unexpected UID 0 accounts in /etc/passwd.")
    if empty_pw:
        issues.append(f"empty password field in /etc/passwd for: {', '.join(empty_pw)}")
        recommendations.append("Ensure all local accounts in /etc/passwd use shadow passwords ('x') or locked accounts.")

    details = {
        "path_issues": path_issues,
        "extra_uid0_accounts": extra_uid0,
        "empty_passwd_markers": empty_pw,
    }

    if issues:
        return CheckResult(
            name="PATH & account hygiene",
            status=Status.ATTENTION,
            finding=f"{len(issues)} hygiene issue(s) detected: {'; '.join(issues[:4])}.",
            explanation=(
                "An unsafe PATH can trick a user into running a malicious program "
                "from the current or world-writable directory, while extra UID 0 "
                "or unshadowed accounts grant unexpected privileges."
            ),
            limitations=limitations,
            recommendations=recommendations,
            details=details,
        )

    return CheckResult(
        name="PATH & account hygiene",
        status=Status.OK,
        finding="PATH entries are safe and /etc/passwd shows no extra UID 0 or empty-password accounts.",
        explanation=(
            "No current-directory ('.') or unprotected world-writable directories "
            "were found in PATH, and only root holds UID 0 in /etc/passwd."
        ),
        limitations=limitations,
        details=details,
    )
