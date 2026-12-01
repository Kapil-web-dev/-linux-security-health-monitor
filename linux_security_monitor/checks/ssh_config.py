"""Read-only OpenSSH daemon configuration hardening audit.

Only inspects ``/etc/ssh/sshd_config`` (and readable ``sshd_config.d/*.conf``
files) when ``sshd`` is installed. Never modifies configuration or runs sudo.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import CommandResult, find_command, is_root, read_small_text, run_command

SSHD_CONFIG = Path("/etc/ssh/sshd_config")
SSHD_CONFIG_D = Path("/etc/ssh/sshd_config.d")


def parse_sshd_options(text: str) -> dict[str, str]:
    """Parse first-occurrence OpenSSH server directives before any Match block.

    OpenSSH applies the first matching directive in ``sshd_config``, so earlier
    values take precedence over later duplicates.
    """
    options: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, value = parts[0].lower(), parts[1].strip().strip("\"'")
        if key == "match":
            # Stop before conditional Match blocks to avoid misattributing overrides.
            break
        if key not in options:
            options[key] = value.lower()
    return options


def _read_effective_options(
    config_path: Path,
    dropin_dir: Path,
    reader: Callable[[Path], tuple[str | None, str | None]],
) -> tuple[dict[str, str] | None, list[str], str | None]:
    text, err = reader(config_path)
    if text is None:
        return None, [], err or "unreadable"

    options: dict[str, str] = {}
    read_files = [str(config_path)]

    # Standard Debian/Fedora sshd_config begins with `Include /etc/ssh/sshd_config.d/*.conf`.
    if dropin_dir.is_dir():
        try:
            dropins = sorted(p for p in dropin_dir.iterdir() if p.suffix == ".conf" and p.is_file())
        except OSError:
            dropins = []
        for dropin in dropins:
            drop_text, _ = reader(dropin)
            if drop_text is None:
                continue
            read_files.append(str(dropin))
            for key, val in parse_sshd_options(drop_text).items():
                options.setdefault(key, val)

    for key, val in parse_sshd_options(text).items():
        options.setdefault(key, val)

    return options, read_files, None


def _parse_sshd_test_output(text: str) -> dict[str, str]:
    options: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or " " not in line:
            continue
        key, _, value = line.partition(" ")
        options[key.strip().lower()] = value.strip().lower()
    return options


def check_ssh_config(
    config_path: Path = SSHD_CONFIG,
    dropin_dir: Path = SSHD_CONFIG_D,
    finder: Callable[[str], str | None] = find_command,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
    runner: Callable[..., CommandResult] | None = None,
    privileged: bool = False,
) -> CheckResult:
    """Audit common hardening settings in sshd_config when sshd is installed."""
    runner = runner or run_command
    use_priv = privileged or is_root()
    limitations = [
        "Only global settings before any conditional Match block are parsed when "
        "reading config files directly.",
        "If drop-in files under /etc/ssh/sshd_config.d require root permissions, "
        "effective daemon defaults may differ.",
    ]

    if not finder("sshd"):
        return CheckResult(
            name="SSH hardening config",
            status=Status.NOT_APPLICABLE,
            finding="OpenSSH server (sshd) is not installed; SSH config audit skipped.",
            explanation="There is no local SSH server daemon to harden.",
            limitations=limitations,
        )

    options: dict[str, str] | None = None
    read_files: list[str] = []
    err: str | None = None

    if use_priv:
        test_res = runner(["sshd", "-T"])
        if test_res.found and test_res.error is None and test_res.returncode == 0 and test_res.stdout.strip():
            options = _parse_sshd_test_output(test_res.stdout)
            read_files = ["sshd -T (effective configuration)"]
            limitations = [
                "Effective global OpenSSH settings were evaluated via 'sshd -T'.",
            ]

    if options is None:
        options, read_files, err = _read_effective_options(config_path, dropin_dir, reader)
        if options is None and use_priv:
            cat_res = runner(["cat", str(config_path)])
            if cat_res.found and cat_res.error is None and cat_res.returncode == 0:
                options = parse_sshd_options(cat_res.stdout)
                read_files = [str(config_path)]
                err = None
    if options is None:
        return CheckResult(
            name="SSH hardening config",
            status=Status.UNKNOWN,
            finding="sshd_config could not be read without elevated privileges.",
            explanation=(
                "The OpenSSH server appears installed, but its configuration file "
                "was not readable by the current user."
            ),
            limitations=[f"Could not read {config_path}: {err}.", *limitations],
        )

    issues: list[str] = []
    recommendations: list[str] = []

    permit_root = options.get("permitrootlogin", "prohibit-password")
    if permit_root == "yes":
        issues.append("PermitRootLogin is set to yes")
        recommendations.append("Set 'PermitRootLogin no' (or 'prohibit-password') in sshd_config.")

    empty_pw = options.get("permitemptypasswords", "no")
    if empty_pw == "yes":
        issues.append("PermitEmptyPasswords is set to yes")
        recommendations.append("Set 'PermitEmptyPasswords no' immediately.")

    pw_auth = options.get("passwordauthentication", "yes")
    if pw_auth == "yes":
        issues.append("PasswordAuthentication is enabled (yes or default)")
        recommendations.append(
            "Prefer SSH keys and set 'PasswordAuthentication no' if password login is not needed."
        )

    x11 = options.get("x11forwarding", "no")
    if x11 == "yes":
        issues.append("X11Forwarding is enabled (yes)")
        recommendations.append("Set 'X11Forwarding no' unless remote GUI forwarding is required.")

    details = {
        "files_read": read_files,
        "parsed_directives": {
            "permitrootlogin": permit_root,
            "permitemptypasswords": empty_pw,
            "passwordauthentication": pw_auth,
            "x11forwarding": x11,
            "pubkeyauthentication": options.get("pubkeyauthentication", "yes"),
        },
        "issues": issues,
    }

    if issues:
        return CheckResult(
            name="SSH hardening config",
            status=Status.ATTENTION,
            finding=f"{len(issues)} SSH configuration setting(s) could be hardened: {'; '.join(issues)}.",
            explanation=(
                "Disabling direct root login, empty passwords, X11 forwarding, and "
                "unnecessary password authentication reduces SSH brute-force and "
                "post-compromise risk."
            ),
            limitations=limitations,
            recommendations=recommendations,
            details=details,
        )

    return CheckResult(
        name="SSH hardening config",
        status=Status.OK,
        finding="Checked OpenSSH daemon settings match common hardening practices.",
        explanation=(
            "PermitRootLogin is restricted, empty passwords are disallowed, "
            "X11Forwarding is off, and password authentication is disabled."
        ),
        limitations=limitations,
        details=details,
    )
