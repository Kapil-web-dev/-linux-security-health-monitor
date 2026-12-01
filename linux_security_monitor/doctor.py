"""Environment diagnostics for Linux Security Health Monitor.

This read-only helper checks which system utilities and log files are visible
to the current user so beginners understand why a check might return Unknown.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Callable

from . import TOOL_NAME, __version__
from .system import Distribution, current_uid, detect_distribution, find_command

DIAGNOSTIC_COMMANDS = (
    ("ufw", "Firewall (Ubuntu/Debian)"),
    ("firewall-cmd", "Firewall (Fedora/RHEL)"),
    ("nft", "Firewall (nftables)"),
    ("ss", "Local listening ports"),
    ("aa-status", "Mandatory access control (AppArmor)"),
    ("getenforce", "Mandatory access control (SELinux)"),
    ("systemctl", "Service & timer queries"),
    ("pgrep", "Running-process fallback for SSH"),
    ("journalctl", "Systemd journal fallback for failed logins"),
    ("dpkg-query", "Package queries (Debian/Ubuntu/Kali)"),
    ("rpm", "Package queries (Fedora/RHEL)"),
)

LOG_CANDIDATES = (
    Path("/var/log/auth.log"),
    Path("/var/log/secure"),
)


def _check_log_access(path: Path) -> str:
    if not path.exists():
        return "not present"
    if os.access(path, os.R_OK):
        return "readable"
    return "present, permission denied (expected without elevated log access)"


def format_doctor_report(
    distro: Distribution | None = None,
    finder: Callable[[str], str | None] = find_command,
    euid: int | None = None,
) -> str:
    """Build a plain-language diagnostic summary of the local environment."""
    current_distro = distro or detect_distribution()
    uid = current_uid() if euid is None else euid
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    local_bin = str(Path.home() / ".local" / "bin")
    path_entries = os.environ.get("PATH", "").split(os.pathsep)
    local_bin_on_path = local_bin in path_entries
    uid_label = (
        "Windows / non-POSIX user"
        if uid is None
        else f"{uid} ({'non-root read-only mode' if uid != 0 else 'root'})"
    )

    lines = [
        f"{TOOL_NAME} {__version__} — Environment Doctor",
        "",
        f"Python: {py_ver} ({'OK (>= 3.10)' if sys.version_info >= (3, 10) else 'Upgrade recommended (< 3.10)'})",
        f"Distribution: {current_distro.pretty_name} (family: {current_distro.family})",
        f"Effective UID: {uid_label}",
        f"~/.local/bin on PATH: {'yes' if local_bin_on_path else 'no'} ({local_bin})",
        "",
        "Read-only system tools:",
    ]

    for cmd, purpose in DIAGNOSTIC_COMMANDS:
        resolved = finder(cmd)
        state = resolved if resolved else "not found"
        lines.append(f"  - {cmd:<14} {state}  [{purpose}]")

    lines.append("")
    lines.append("Authentication log files:")
    for log_path in LOG_CANDIDATES:
        lines.append(f"  - {str(log_path):<20} {_check_log_access(log_path)}")

    lines.extend(
        [
            "",
            "Note: Missing tools or unreadable logs are normal on many systems and",
            "are safely reported as Unknown rather than crashing or using sudo.",
        ]
    )
    return "\n".join(lines)
