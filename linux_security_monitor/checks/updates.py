"""Automatic security update indicators.

Linux distributions use different mechanisms, so this check is deliberately
conservative. It reads only two specific configuration files and asks
systemd about known timers. If the system cannot be checked reliably, the
result is Unknown rather than a guess.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import (
    CommandResult,
    Distribution,
    query_systemd_unit,
    read_small_text,
    run_command,
)

APT_AUTO_CONFIG = Path("/etc/apt/apt.conf.d/20auto-upgrades")
APT_CONFIG_CANDIDATES = (
    APT_AUTO_CONFIG,
    Path("/etc/apt/apt.conf.d/10periodic"),
    Path("/etc/apt/apt.conf.d/02periodic"),
)
DNF_AUTO_CONFIG = Path("/etc/dnf/automatic.conf")

_APT_UPGRADE_SETTING = re.compile(
    r'^\s*APT::Periodic::Unattended-Upgrade\s+"([^"]*)"\s*;', re.MULTILINE
)
_DNF_APPLY_SETTING = re.compile(r"^\s*apply_updates\s*=\s*(\S+)\s*$", re.IGNORECASE)


def parse_apt_unattended_upgrade(text: str) -> str | None:
    """Return the APT::Periodic::Unattended-Upgrade value, if present."""
    matches = _APT_UPGRADE_SETTING.findall(text)
    return matches[-1].strip() if matches else None


def parse_dnf_apply_updates(text: str) -> str | None:
    """Return ``apply_updates`` from the [commands] section of dnf config."""
    section = ""
    value: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section != "commands":
            continue
        match = _DNF_APPLY_SETTING.match(line)
        if match:
            value = match.group(1).strip().strip("\"'").lower()
    return value


def _is_truthy(value: str | None) -> bool:
    if value is None:
        return False
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on", "enabled"}:
        return True
    try:
        return int(normalized) > 0
    except ValueError:
        return False


def _is_falsey(value: str | None) -> bool:
    if value is None:
        return False
    normalized = value.strip().lower()
    if normalized in {"0", "false", "no", "off", "disabled"}:
        return True
    try:
        return int(normalized) == 0
    except ValueError:
        return False


def _package_installed(
    package: str, runner: Callable[..., CommandResult]
) -> bool | None:
    """Check package presence without installing or querying repositories.

    Returns None when the package database tool is unavailable or errored.
    """
    dpkg = runner(["dpkg-query", "-W", "-f=${Status}", package])
    if dpkg.found:
        if dpkg.error:
            return None
        if dpkg.returncode == 0 and "install ok installed" in dpkg.stdout.lower():
            return True
        if dpkg.returncode != 0 or "not-installed" in dpkg.stdout.lower():
            return False
        return None

    rpm = runner(["rpm", "-q", package])
    if rpm.found:
        if rpm.error:
            return None
        if rpm.returncode == 0 and rpm.stdout.strip():
            return True
        if rpm.returncode == 1:
            return False
    return None


def _timer_note(state: object) -> str:
    active = getattr(state, "active", "unknown")
    enabled = getattr(state, "enabled", "unknown")
    return f"timer active={active}, enabled={enabled}"


def _read_apt_setting(
    runner: Callable[..., CommandResult],
    reader: Callable[[Path], tuple[str | None, str | None]],
) -> tuple[str | None, str | None, list[str]]:
    """Locate APT::Periodic::Unattended-Upgrade from config files or apt-config."""
    read_errors: list[str] = []
    for candidate in APT_CONFIG_CANDIDATES:
        text, err = reader(candidate)
        if text is None:
            read_errors.append(f"{candidate}: {err or 'not found'}")
            continue
        setting = parse_apt_unattended_upgrade(text)
        if setting is not None:
            return setting, str(candidate), read_errors

    apt_cfg = runner(["apt-config", "dump", "APT::Periodic"])
    if apt_cfg.found and apt_cfg.error is None and apt_cfg.returncode == 0:
        setting = parse_apt_unattended_upgrade(apt_cfg.stdout)
        if setting is not None:
            return setting, "apt-config dump APT::Periodic", read_errors
    return None, None, read_errors


def _check_apt(
    runner: Callable[..., CommandResult],
    reader: Callable[[Path], tuple[str | None, str | None]],
) -> CheckResult:
    limitations = [
        "Only APT::Periodic::Unattended-Upgrade and the unattended-upgrades "
        "package were checked; custom cron jobs or central patch management "
        "tools are outside this check.",
        "Automatic upgrades may exclude some packages (for example third-party "
        "repositories) and do not necessarily reboot when required.",
        "This check does not run updates, verify their success, or change any "
        "configuration.",
    ]

    setting, source_label, read_errors = _read_apt_setting(runner, reader)
    timer = query_systemd_unit("apt-daily-upgrade.timer", runner)
    package = _package_installed("unattended-upgrades", runner)
    details = {
        "mechanism": "APT periodic / unattended-upgrades",
        "config": source_label or str(APT_AUTO_CONFIG),
        "package_detected": package,
        "timer": {
            "active": timer.active,
            "enabled": timer.enabled,
            "error": timer.error,
        },
    }

    if setting is None:
        if package is False:
            return CheckResult(
                name="Automatic security updates",
                status=Status.ATTENTION,
                finding=(
                    "Automatic APT security updates are not configured "
                    "(unattended-upgrades is not installed)."
                ),
                explanation=(
                    "Neither the unattended-upgrades package nor an "
                    "APT::Periodic::Unattended-Upgrade setting was found. Security "
                    "patches will only be applied when you update manually or "
                    "through another management tool."
                ),
                limitations=limitations,
                recommendations=[
                    "If automatic security updates are desired, install and enable them: "
                    "'sudo apt update && sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades'.",
                    "Alternatively, run 'sudo apt update && sudo apt upgrade' on a regular schedule.",
                ],
                details=details,
            )

        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding="APT automatic-upgrade configuration could not be confirmed.",
            explanation=(
                "This distribution uses APT, but no APT::Periodic::Unattended-Upgrade "
                "setting was found in standard config files or apt-config. Automatic "
                "updates may still be scheduled another way."
            ),
            limitations=[*read_errors[:2], *limitations],
            details=details,
        )

    details["config_value"] = setting

    if _is_falsey(setting):
        return CheckResult(
            name="Automatic security updates",
            status=Status.ATTENTION,
            finding="APT automatic upgrades are switched off.",
            explanation=(
                "The APT periodic setting indicates that unattended upgrades "
                "are disabled. Security updates can still be installed "
                "manually, and an organisation may manage updates centrally. "
                "This tool will not enable them for you."
            ),
            limitations=limitations,
            recommendations=[
                "Run 'sudo dpkg-reconfigure -plow unattended-upgrades' if you want to enable automatic security updates."
            ],
            details=details,
        )

    if not _is_truthy(setting):
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding="The APT automatic-upgrade setting has an unrecognised value.",
            explanation=(
                "The setting was read, but its meaning is not one this beginner-"
                "friendly checker safely understands. No conclusion is drawn."
            ),
            limitations=limitations,
            details=details,
        )

    if package is False:
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding=(
                "Automatic upgrades are requested, but the unattended-upgrades "
                "package was not detected."
            ),
            explanation=(
                "The APT setting is enabled, yet the usual helper package could "
                "not be found through the local package database. The setting "
                "may not take effect as expected."
            ),
            limitations=[
                "Package presence was checked with the local dpkg database only.",
                *limitations,
            ],
            details=details,
        )

    if package is None:
        finding = (
            "APT automatic upgrades appear enabled, but package presence could "
            "not be confirmed."
        )
        explanation = (
            "The APT periodic setting requests unattended upgrades, but the "
            "local package database could not be queried to confirm whether "
            "the unattended-upgrades package is installed."
        )
        status = Status.UNKNOWN
    else:
        finding = (
            "APT automatic upgrades appear enabled and unattended-upgrades is "
            "installed."
        )
        explanation = (
            "The APT periodic setting requests unattended upgrades and the "
            "local package database contains the helper that performs them. "
            "Actual update success depends on the timer, network access, and "
            "repository configuration."
        )
        status = Status.OK

    if timer.error:
        limitations.append(f"systemd timer state was not fully available: {timer.error}.")
    elif timer.enabled.startswith("disabled") or timer.active in {"inactive", "failed"}:
        limitations.append(
            "The apt-daily-upgrade.timer is not currently active/enabled. APT "
            "periodic tasks can also be started by other schedulers, so this "
            "does not prove automatic updates are off."
        )

    return CheckResult(
        name="Automatic security updates",
        status=status,
        finding=finding,
        explanation=explanation,
        limitations=limitations,
        details=details,
    )


def _check_dnf(
    runner: Callable[..., CommandResult],
    reader: Callable[[Path], tuple[str | None, str | None]],
) -> CheckResult:
    limitations = [
        "Only /etc/dnf/automatic.conf was read; other configuration can "
        "override its values.",
        "Automatic updates may exclude packages or require a reboot, which is "
        "outside this check.",
        "This check does not install updates or change the dnf-automatic timer.",
    ]

    text, read_error = reader(DNF_AUTO_CONFIG)
    package = _package_installed("dnf-automatic", runner)
    timer = query_systemd_unit("dnf-automatic.timer", runner)
    details = {
        "mechanism": "dnf-automatic",
        "config": str(DNF_AUTO_CONFIG),
        "package_detected": package,
        "timer": {
            "active": timer.active,
            "enabled": timer.enabled,
            "error": timer.error,
        },
    }

    if text is None:
        if package is False:
            finding = "No dnf-automatic package or configuration was detected."
        else:
            finding = "The dnf-automatic configuration could not be read."
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding=finding,
            explanation=(
                "This distribution uses DNF, but the usual automatic-update "
                "configuration was unavailable. Updates may be scheduled in "
                "another way, so the state is reported as Unknown."
            ),
            limitations=[
                f"Could not read {DNF_AUTO_CONFIG}: {read_error or 'not found'}.",
                *limitations,
            ],
            details=details,
        )

    setting = parse_dnf_apply_updates(text)
    details["config_value"] = setting

    if setting is None:
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding="The dnf-automatic apply_updates setting was not found.",
            explanation=(
                "The automatic.conf file does not contain a clear [commands] "
                "apply_updates value. The distribution default may be to "
                "download without installing, so no conclusion is drawn."
            ),
            limitations=limitations,
            details=details,
        )

    if _is_falsey(setting):
        return CheckResult(
            name="Automatic security updates",
            status=Status.ATTENTION,
            finding="dnf-automatic is configured not to apply updates.",
            explanation=(
                "The configuration indicates that dnf-automatic may download "
                "metadata or updates without installing them. Updates can still "
                "be applied manually or by central management."
            ),
            limitations=limitations,
            details=details,
        )

    if not _is_truthy(setting):
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding="The dnf-automatic apply_updates value was not recognised.",
            explanation="No safe conclusion can be drawn from this value.",
            limitations=limitations,
            details=details,
        )

    if package is False:
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding=(
                "dnf-automatic is configured to apply updates, but its package "
                "was not detected."
            ),
            explanation=(
                "The configuration file is enabled, but the local RPM database "
                "does not show dnf-automatic. The configuration may be unused."
            ),
            limitations=limitations,
            details=details,
        )

    if timer.error:
        return CheckResult(
            name="Automatic security updates",
            status=Status.UNKNOWN,
            finding=(
                "dnf-automatic is enabled, but the systemd timer state could not "
                "be confirmed."
            ),
            explanation=(
                "The configuration is present, but without a confirmed timer it "
                "is unclear whether updates run automatically."
            ),
            limitations=[f"Timer error: {timer.error}", *limitations],
            details=details,
        )

    if not timer.enabled.startswith("enabled"):
        return CheckResult(
            name="Automatic security updates",
            status=Status.ATTENTION,
            finding="dnf-automatic is enabled in configuration, but its timer is not enabled.",
            explanation=(
                "The configuration asks dnf-automatic to apply updates, but the "
                "systemd timer that usually runs it is not enabled. Another "
                "scheduler could invoke it, but the normal automatic path "
                "appears incomplete."
            ),
            limitations=[_timer_note(timer), *limitations],
            details=details,
        )

    return CheckResult(
        name="Automatic security updates",
        status=Status.OK,
        finding="dnf-automatic appears enabled with an enabled systemd timer.",
        explanation=(
            "The configuration asks dnf-automatic to apply updates and the "
            "systemd timer is enabled. Actual success depends on network and "
            "repository availability."
        ),
        limitations=limitations,
        details=details,
    )


def check_updates(
    distro: Distribution,
    runner: Callable[..., CommandResult] | None = None,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
) -> CheckResult:
    """Check for common automatic-update mechanisms on this distribution."""
    runner = runner or run_command

    if distro.family == "debian":
        return _check_apt(runner, reader)
    if distro.family == "fedora":
        return _check_dnf(runner, reader)

    return CheckResult(
        name="Automatic security updates",
        status=Status.UNKNOWN,
        finding="No supported automatic-update mechanism was identified.",
        explanation=(
            f"The detected distribution ({distro.pretty_name or distro.id}) "
            "does not match one of the automatic-update layouts this tool "
            "understands. Automatic updates may exist through another tool, a "
            "systemd timer, or central management. The check gives no guess."
        ),
        limitations=[
            "Supported layouts: Debian/Ubuntu/Kali APT unattended-upgrades and "
            "Fedora/RHEL dnf-automatic.",
            "This check does not inspect cron jobs, configuration management, "
            "or third-party update tools.",
            "No configuration was changed and no packages were installed.",
        ],
        details={
            "mechanism": "unrecognised",
            "distribution_family": distro.family,
        },
    )
