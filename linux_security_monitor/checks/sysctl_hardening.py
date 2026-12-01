"""Read-only kernel and network sysctl hardening audit.

Reads values directly from ``/proc/sys`` without running sysctl or using sudo.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import read_small_text


@dataclass(frozen=True)
class SysctlRule:
    key: str
    proc_path: Path
    expected: tuple[str, ...]
    title: str
    impact: str


SYSCTL_RULES: tuple[SysctlRule, ...] = (
    SysctlRule(
        key="kernel.randomize_va_space",
        proc_path=Path("/proc/sys/kernel/randomize_va_space"),
        expected=("2",),
        title="ASLR (address space layout randomization)",
        impact="Full ASLR (2) helps protect against memory-corruption exploits.",
    ),
    SysctlRule(
        key="kernel.kptr_restrict",
        proc_path=Path("/proc/sys/kernel/kptr_restrict"),
        expected=("1", "2"),
        title="Kernel pointer restriction",
        impact="Hiding kernel pointers (1 or 2) makes kernel exploitation harder.",
    ),
    SysctlRule(
        key="kernel.dmesg_restrict",
        proc_path=Path("/proc/sys/kernel/dmesg_restrict"),
        expected=("1",),
        title="dmesg log restriction",
        impact="Restricting dmesg (1) prevents unprivileged users from reading kernel diagnostics.",
    ),
    SysctlRule(
        key="fs.protected_symlinks",
        proc_path=Path("/proc/sys/fs/protected_symlinks"),
        expected=("1",),
        title="Protected symlinks",
        impact="Blocks certain symlink race attacks in world-writable directories like /tmp.",
    ),
    SysctlRule(
        key="fs.protected_hardlinks",
        proc_path=Path("/proc/sys/fs/protected_hardlinks"),
        expected=("1",),
        title="Protected hardlinks",
        impact="Prevents unprivileged users from creating hardlinks to files they do not own.",
    ),
    SysctlRule(
        key="net.ipv4.tcp_syncookies",
        proc_path=Path("/proc/sys/net/ipv4/tcp_syncookies"),
        expected=("1",),
        title="TCP SYN cookies",
        impact="Helps protect TCP services against SYN flood exhaustion.",
    ),
    SysctlRule(
        key="net.ipv4.conf.all.accept_redirects",
        proc_path=Path("/proc/sys/net/ipv4/conf/all/accept_redirects"),
        expected=("0",),
        title="Ignore ICMP redirects",
        impact="Disabling ICMP redirects (0) prevents route-tampering attacks.",
    ),
    SysctlRule(
        key="net.ipv4.conf.all.send_redirects",
        proc_path=Path("/proc/sys/net/ipv4/conf/all/send_redirects"),
        expected=("0",),
        title="Disable ICMP send redirects",
        impact="Non-router hosts should not send ICMP routing redirects (0).",
    ),
    SysctlRule(
        key="net.ipv4.icmp_echo_ignore_broadcasts",
        proc_path=Path("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts"),
        expected=("1",),
        title="Ignore broadcast ICMP pings",
        impact="Ignoring broadcast pings (1) prevents Smurf-style amplification.",
    ),
)


def check_sysctl_hardening(
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
    rules: tuple[SysctlRule, ...] = SYSCTL_RULES,
) -> CheckResult:
    """Audit common kernel hardening parameters in /proc/sys."""
    passed: list[dict[str, str]] = []
    weak: list[dict[str, str]] = []
    unreadable: list[str] = []

    for rule in rules:
        text, error = reader(rule.proc_path)
        if text is None:
            unreadable.append(f"{rule.key} ({error or 'unavailable'})")
            continue
        actual = text.strip()
        entry = {
            "key": rule.key,
            "title": rule.title,
            "actual": actual,
            "expected": " or ".join(rule.expected),
        }
        if actual in rule.expected:
            passed.append(entry)
        else:
            weak.append(entry)

    limitations = [
        "Only a core subset of kernel/network sysctl keys in /proc/sys is checked.",
        "Some sysctl keys may be hidden inside containers or non-privileged namespaces.",
    ]
    if unreadable:
        limitations.append("Unavailable keys: " + ", ".join(unreadable))

    details = {
        "checked_count": len(passed) + len(weak),
        "passed": passed,
        "needs_attention": weak,
        "unreadable_count": len(unreadable),
    }

    if not passed and not weak:
        return CheckResult(
            name="Kernel & sysctl hardening",
            status=Status.UNKNOWN,
            finding="No kernel sysctl parameters could be read.",
            explanation=(
                "The /proc/sys interface did not expose the expected hardening keys, "
                "which can happen in restricted containers."
            ),
            limitations=limitations,
            details=details,
        )

    if weak:
        weak_summary = ", ".join(
            f"{item['key']}={item['actual']} (expected {item['expected']})"
            for item in weak[:4]
        )
        if len(weak) > 4:
            weak_summary += f", and {len(weak) - 4} more"
        recommendations = [
            f"Consider setting {item['key']}={item['expected'].split(' or ')[0]} in /etc/sysctl.d/99-hardening.conf."
            for item in weak[:5]
        ]
        return CheckResult(
            name="Kernel & sysctl hardening",
            status=Status.ATTENTION,
            finding=(
                f"{len(weak)} of {len(passed) + len(weak)} kernel hardening "
                f"parameters could be tightened: {weak_summary}."
            ),
            explanation=(
                "Kernel sysctl settings control memory randomization, symlink/hardlink "
                "protections, and network stack defenses. Tightening weak values "
                "reduces local privilege-escalation and network-spoofing surface."
            ),
            limitations=limitations,
            recommendations=recommendations,
            details=details,
        )

    return CheckResult(
        name="Kernel & sysctl hardening",
        status=Status.OK,
        finding=f"All {len(passed)} checked kernel/network hardening parameters match recommended values.",
        explanation=(
            "ASLR, kernel pointer hiding, symlink/hardlink protections, and basic "
            "IPv4 ICMP/SYN protections are all enabled."
        ),
        limitations=limitations,
        details=details,
    )
