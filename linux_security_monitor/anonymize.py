"""Privacy masking and fictional demo-report generation.

Allows running, sharing, and hosting Linux Security Health Monitor without
exposing real usernames, home directory paths, or local host identifiers.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import CheckResult, Status
from .report import build_report
from .system import Distribution

_HOME_PATH_RE = re.compile(r"/home/[^/\s:,;\"']+")


def _replace_sensitive_strings(
    value: Any,
    replacements: list[tuple[str, str]],
) -> Any:
    if isinstance(value, str):
        updated = value
        for old, new in replacements:
            if old:
                updated = updated.replace(old, new)
        updated = _HOME_PATH_RE.sub("/home/masked-user", updated)
        return updated
    if isinstance(value, list):
        return [_replace_sensitive_strings(item, replacements) for item in value]
    if isinstance(value, dict):
        return {
            key: _replace_sensitive_strings(val, replacements)
            for key, val in value.items()
        }
    return value


def anonymize_report(
    report: dict[str, Any],
    host_label: str = "masked-host",
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Return a copy of ``report`` with usernames and home paths masked."""
    masked = copy.deepcopy(report)
    replacements: list[tuple[str, str]] = []

    current_home = str(home_dir or Path.home())
    if current_home and current_home != "/":
        replacements.append((current_home, "~"))

    # Discover non-root admin account names from the Administrator accounts check.
    admin_map: dict[str, str] = {}
    for check in masked.get("checks", []):
        if check.get("name") == "Administrator accounts":
            details = check.get("details", {})
            accounts = details.get("admin_accounts", [])
            counter = 1
            for name in accounts:
                if isinstance(name, str) and name and name != "root":
                    alias = f"admin-{counter}"
                    admin_map[name] = alias
                    counter += 1
            if isinstance(accounts, list):
                details["admin_accounts"] = [
                    admin_map.get(name, name) for name in accounts
                ]

    for real_name, alias in sorted(admin_map.items(), key=lambda item: -len(item[0])):
        replacements.append((real_name, alias))

    masked = _replace_sensitive_strings(masked, replacements)
    masked["host_label"] = host_label
    masked["anonymized"] = True
    notes = list(masked.get("notes", []))
    notes.append(
        "This report was anonymized before storage or sharing (local usernames "
        "and home paths were masked)."
    )
    masked["notes"] = notes
    return masked


def build_demo_report(generated_at: datetime | None = None) -> dict[str, Any]:
    """Generate a 100% fictional 14-check audit report for demo/server showcase."""
    distro = Distribution(
        id="ubuntu",
        name="Ubuntu",
        version="24.04",
        pretty_name="Ubuntu 24.04.1 LTS (Fictional Demo Host)",
        id_like=("debian",),
    )
    results = [
        CheckResult(
            name="Disk space",
            status=Status.OK,
            finding="All 2 checked filesystems have at least 15.0% free space: / (64.2% free, 35.8% used), /var (51.0% free, 49.0% used).",
            explanation="Sufficient disk space prevents failed security updates and interrupted logging.",
            limitations=["Fictional demo data; no real machine was queried."],
        ),
        CheckResult(
            name="Firewall",
            status=Status.OK,
            finding="A firewall appears active (reported by: ufw).",
            explanation="Host-based filtering is enabled.",
            limitations=["Fictional demo data; rule quality is not audited."],
        ),
        CheckResult(
            name="Automatic security updates",
            status=Status.ATTENTION,
            finding="APT automatic upgrades are switched off.",
            explanation="Unattended security updates are disabled in this demo configuration.",
            recommendations=["Run 'sudo dpkg-reconfigure -plow unattended-upgrades' to enable automatic security updates."],
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="Mandatory access control",
            status=Status.OK,
            finding="Mandatory Access Control is active (AppArmor (38 enforce, 2 complain)).",
            explanation="AppArmor restricts service capabilities.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="System services health",
            status=Status.OK,
            finding="No failed systemd units were reported.",
            explanation="All tracked services are running normally.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="Administrator accounts",
            status=Status.OK,
            finding="2 accounts with a local administrative indicator: demo-admin, root.",
            explanation="Local administrative group membership matches expected baseline.",
            limitations=["Fictional demo data."],
            details={"admin_accounts": ["demo-admin", "root"]},
        ),
        CheckResult(
            name="Sudoers privilege policy",
            status=Status.OK,
            finding="No NOPASSWD or !authenticate rules found across 2 sudoers file(s).",
            explanation="Privilege escalation requires password confirmation.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="PATH & account hygiene",
            status=Status.OK,
            finding="PATH entries are safe and /etc/passwd shows no extra UID 0 or empty-password accounts.",
            explanation="No relative or world-writable PATH entries detected.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="Sensitive file permissions",
            status=Status.OK,
            finding="All 7 checked system and ~/.ssh paths have safe ownership and permissions.",
            explanation="Critical account and SSH files are protected.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="SSH server",
            status=Status.OK,
            finding="The SSH server is installed and active (systemd unit(s): ssh).",
            explanation="OpenSSH daemon is running.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="SSH hardening config",
            status=Status.ATTENTION,
            finding="1 SSH configuration setting(s) could be hardened: PasswordAuthentication is enabled (yes or default).",
            explanation="Key-based SSH authentication reduces brute-force exposure.",
            recommendations=["Prefer SSH keys and set 'PasswordAuthentication no' in sshd_config."],
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="Listening network ports",
            status=Status.OK,
            finding="1 network-exposed listening port (tcp/22) and 2 loopback-only listeners.",
            explanation="Only expected SSH service is reachable externally.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="Kernel & sysctl hardening",
            status=Status.OK,
            finding="All 9 checked kernel/network hardening parameters match recommended values.",
            explanation="ASLR, kptr_restrict, symlink protection, and SYN cookies are active.",
            limitations=["Fictional demo data."],
        ),
        CheckResult(
            name="Failed logins",
            status=Status.UNKNOWN,
            finding="Authentication logs could not be read.",
            explanation="Demo placeholder showing how permission-restricted logs appear as Unknown.",
            limitations=["Fictional demo data; no real logs were accessed."],
        ),
    ]
    report = build_report(
        results,
        distro,
        generated_at=generated_at,
        report_type="demo-security-audit",
    )
    report["host_label"] = "demo-node-01"
    report["demo"] = True
    return report
