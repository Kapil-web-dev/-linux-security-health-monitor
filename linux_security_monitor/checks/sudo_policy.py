"""Read-only audit of /etc/sudoers and /etc/sudoers.d policy rules.

Inspects sudoers rules for ``NOPASSWD`` or ``!authenticate`` entries when
readable (or via allowlisted ``--use-sudo`` read-only commands). Reports
``Unknown`` when elevated access is not enabled.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import CommandResult, is_root, read_small_text, run_command

SUDOERS_PATH = Path("/etc/sudoers")
SUDOERS_D = Path("/etc/sudoers.d")

_NOPASSWD_RE = re.compile(r"\bNOPASSWD\s*:", re.IGNORECASE)
_NOAUTH_RE = re.compile(r"!authenticate\b", re.IGNORECASE)


def parse_sudoers_rules(text: str, source: str) -> dict[str, list[str]]:
    """Find NOPASSWD and !authenticate lines in sudoers content."""
    nopasswd: list[str] = []
    noauth: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _NOPASSWD_RE.search(line):
            nopasswd.append(f"{source}: {' '.join(line.split())[:100]}")
        if _NOAUTH_RE.search(line):
            noauth.append(f"{source}: {' '.join(line.split())[:100]}")
    return {"nopasswd": nopasswd, "noauth": noauth}


def _read_with_optional_sudo(
    path: Path,
    reader: Callable[[Path], tuple[str | None, str | None]],
    runner: Callable[..., CommandResult],
    use_priv: bool,
) -> tuple[str | None, str | None]:
    text, err = reader(path)
    if text is not None:
        return text, None
    if use_priv:
        res = runner(["cat", str(path)])
        if res.found and res.error is None and res.returncode == 0:
            return res.stdout, None
    return None, err


def _list_dropins(
    dropin_dir: Path,
    runner: Callable[..., CommandResult],
    use_priv: bool,
) -> list[Path]:
    try:
        if dropin_dir.is_dir():
            return sorted(
                p
                for p in dropin_dir.iterdir()
                if p.is_file() and not p.name.startswith(".") and "~" not in p.name
            )
    except OSError:
        pass
    if use_priv:
        res = runner(["ls", "-1", str(dropin_dir)])
        if res.found and res.error is None and res.returncode == 0:
            entries = []
            for name in sorted(res.stdout.splitlines()):
                clean = name.strip()
                if clean and "/" not in clean and not clean.startswith(".") and "~" not in clean:
                    entries.append(dropin_dir / clean)
            return entries
    return []


def check_sudo_policy(
    sudoers_path: Path = SUDOERS_PATH,
    dropin_dir: Path = SUDOERS_D,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
    runner: Callable[..., CommandResult] | None = None,
    privileged: bool = False,
) -> CheckResult:
    """Audit sudoers rules for passwordless privilege escalation."""
    runner = runner or run_command
    use_priv = privileged or is_root()

    limitations = [
        "Only local /etc/sudoers and /etc/sudoers.d files were inspected; "
        "LDAP/SSSD sudo rules and polkit policies are outside scope.",
    ]

    main_text, main_err = _read_with_optional_sudo(sudoers_path, reader, runner, use_priv)
    if main_text is None:
        return CheckResult(
            name="Sudoers privilege policy",
            status=Status.UNKNOWN,
            finding="Sudoers policy files could not be read without elevated privileges.",
            explanation=(
                "The /etc/sudoers file is restricted to root by design. Re-run with "
                "--use-sudo or sudo to audit NOPASSWD and privilege rules."
            ),
            limitations=[f"Could not read {sudoers_path}: {main_err or 'permission denied'}.", *limitations],
        )

    all_findings = parse_sudoers_rules(main_text, str(sudoers_path))
    files_read = [str(sudoers_path)]
    unreadable_dropins: list[str] = []

    for dropin in _list_dropins(dropin_dir, runner, use_priv):
        if dropin.name == "README":
            continue
        drop_text, drop_err = _read_with_optional_sudo(dropin, reader, runner, use_priv)
        if drop_text is None:
            unreadable_dropins.append(f"{dropin} ({drop_err or 'unreadable'})")
            continue
        files_read.append(str(dropin))
        parsed = parse_sudoers_rules(drop_text, str(dropin))
        all_findings["nopasswd"].extend(parsed["nopasswd"])
        all_findings["noauth"].extend(parsed["noauth"])

    if unreadable_dropins:
        limitations.append("Unreadable drop-in files: " + ", ".join(unreadable_dropins))

    nopasswd_hits = all_findings["nopasswd"]
    noauth_hits = all_findings["noauth"]
    total_hits = len(nopasswd_hits) + len(noauth_hits)

    details = {
        "files_read": files_read,
        "nopasswd_count": len(nopasswd_hits),
        "noauth_count": len(noauth_hits),
        "flagged_rules": (nopasswd_hits + noauth_hits)[:20],
    }

    if total_hits:
        return CheckResult(
            name="Sudoers privilege policy",
            status=Status.ATTENTION,
            finding=f"Found {total_hits} passwordless sudo rule(s) (NOPASSWD / !authenticate).",
            explanation=(
                "Rules with NOPASSWD or !authenticate let the matched account run "
                "privileged commands without confirming a password, which increases "
                "impact if that user session is compromised."
            ),
            limitations=limitations,
            recommendations=[
                "Review flagged NOPASSWD / !authenticate entries with 'sudo visudo' and require passwords where practical."
            ],
            details=details,
        )

    return CheckResult(
        name="Sudoers privilege policy",
        status=Status.OK,
        finding=f"No NOPASSWD or !authenticate rules found across {len(files_read)} sudoers file(s).",
        explanation=(
            "Audited sudoers rules require authentication before running privileged commands."
        ),
        limitations=limitations,
        details=details,
    )
