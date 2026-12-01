"""Firewall detection using read-only status commands.

The presence of ``ufw`` or ``firewall-cmd`` is not proof that a firewall is
active, so the check only reports Active when a tool actually shows active
state or an nftables ruleset.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from ..models import CheckResult, Status
from ..system import CommandResult, run_command


@dataclass(frozen=True)
class FirewallObservation:
    tool: str
    state: str  # "active", "inactive", "unknown", or "unavailable"
    detail: str


def _short_text(value: str, limit: int = 180) -> str:
    text = " ".join(value.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _error_detail(result: CommandResult) -> str:
    if result.error:
        return _short_text(result.error)
    if result.output:
        return _short_text(result.output)
    return f"Command exited with status {result.returncode}"


def observe_ufw(runner: Callable[..., CommandResult] = run_command) -> FirewallObservation:
    """Ask ufw for its status. Never changes firewall rules."""
    result = runner(["ufw", "status"])
    if not result.found:
        return FirewallObservation("ufw", "unavailable", "ufw is not installed")

    text = result.output.lower()
    if "status: active" in text:
        return FirewallObservation("ufw", "active", "ufw reports: Status: active")
    if "status: inactive" in text:
        return FirewallObservation("ufw", "inactive", "ufw reports: Status: inactive")
    return FirewallObservation(
        "ufw",
        "unknown",
        f"ufw status could not be interpreted: {_error_detail(result)}",
    )


def observe_firewalld(
    runner: Callable[..., CommandResult] = run_command,
) -> FirewallObservation:
    """Ask firewalld whether its daemon is running."""
    result = runner(["firewall-cmd", "--state"])
    if not result.found:
        return FirewallObservation(
            "firewall-cmd", "unavailable", "firewalld is not installed"
        )

    text = result.output.strip().lower()
    if text == "running" or text.startswith("running\n"):
        return FirewallObservation(
            "firewall-cmd", "active", "firewalld reports: running"
        )
    if "not running" in text:
        return FirewallObservation(
            "firewall-cmd", "inactive", "firewalld reports: not running"
        )
    return FirewallObservation(
        "firewall-cmd",
        "unknown",
        f"firewalld state could not be interpreted: {_error_detail(result)}",
    )


def nft_has_rules(text: str) -> bool:
    """Return True when nft output contains a base chain or a rule line.

    Table and chain declarations alone are not enough to claim active
    filtering; a base chain hook or at least one rule line is required.
    """
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line in {"}"}:
            continue
        if re.search(r"\bhook\s+(input|output|forward)\b", line):
            return True
        if line.startswith(("table ", "chain ", "type ", "policy ")):
            continue
        # Remaining lines inside an nftables chain are rules. This is a simple
        # heuristic, not a full parser.
        if "{" not in line or ";" in line:
            return True
    return False


def observe_nft(runner: Callable[..., CommandResult] = run_command) -> FirewallObservation:
    """Read the nftables ruleset using a bounded, read-only command."""
    result = runner(["nft", "list", "ruleset"])
    if not result.found:
        return FirewallObservation("nft", "unavailable", "nft is not installed")
    if result.error:
        return FirewallObservation("nft", "unknown", _error_detail(result))
    if result.returncode != 0:
        return FirewallObservation(
            "nft",
            "unknown",
            "nft could not list the ruleset (often this needs root access): "
            + _error_detail(result),
        )
    if nft_has_rules(result.stdout):
        return FirewallObservation(
            "nft",
            "active",
            "nftables contains a base chain hook or rule entries",
        )
    return FirewallObservation("nft", "inactive", "nftables has no visible rules")


def interpret_observations(
    observations: list[FirewallObservation],
) -> tuple[Status, str, str, list[str]]:
    """Turn tool observations into a status, finding, explanation, limits."""
    available = [item for item in observations if item.state != "unavailable"]
    active = [item for item in available if item.state == "active"]
    inactive = [item for item in available if item.state == "inactive"]
    unknown = [item for item in available if item.state == "unknown"]

    if active:
        tools = ", ".join(item.tool for item in active)
        return (
            Status.OK,
            f"A firewall appears active (reported by: {tools}).",
            "At least one available firewall tool reported active filtering or "
            "an nftables ruleset. This is evidence of a firewall, but it does "
            "not prove that the rules are complete or correct for this host.",
            [],
        )

    if available and not unknown and inactive:
        tools = ", ".join(item.tool for item in inactive)
        return (
            Status.ATTENTION,
            f"No active firewall was detected (checked: {tools}).",
            "The available firewall tools reported inactive state. Some "
            "environments rely on a network firewall or cloud security group "
            "instead of host-based filtering. Confirm what this computer is "
            "expected to use before changing anything.",
            [],
        )

    if not available:
        return (
            Status.UNKNOWN,
            "No supported firewall tool was found.",
            "The check looks for ufw, firewall-cmd, or nft. None were available, "
            "so the firewall state cannot be determined. A firewall may still "
            "exist through another tool or a network device.",
            ["No supported firewall command was found on PATH."],
        )

    details = "; ".join(
        f"{item.tool}: {item.state} ({item.detail})" for item in available
    )
    return (
        Status.UNKNOWN,
        "The firewall state could not be determined reliably.",
        "At least one installed firewall tool could not be queried, so the "
        "program cannot say whether filtering is active. Permission errors are "
        "common for firewall status commands; this tool never uses sudo.",
        [details],
    )


def check_firewall(
    runner: Callable[..., CommandResult] | None = None,
) -> CheckResult:
    """Detect active firewall software without changing anything."""
    runner = runner or run_command
    observations = [
        observe_ufw(runner),
        observe_firewalld(runner),
        observe_nft(runner),
    ]
    status, finding, explanation, extra_limits = interpret_observations(observations)

    limitations = [
        "A firewall command being installed is not evidence that filtering is "
        "active. Only actual status output is used.",
        "This check reads status only. It does not evaluate whether firewall "
        "rules are complete, correctly ordered, or suited to this computer.",
        "Other firewalls, router rules, and cloud network controls are outside "
        "the scope of this check.",
        *extra_limits,
    ]

    return CheckResult(
        name="Firewall",
        status=status,
        finding=finding,
        explanation=explanation,
        limitations=limitations,
        details={
            "tools": [
                {"tool": item.tool, "state": item.state, "detail": item.detail}
                for item in observations
            ]
        },
    )
