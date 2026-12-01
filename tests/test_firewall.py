"""Tests for the read-only firewall check."""

from __future__ import annotations

import unittest

from linux_security_monitor.checks.firewall import (
    check_firewall,
    nft_has_rules,
)
from linux_security_monitor.models import Status
from linux_security_monitor.system import CommandResult


def _runner_from_map(responses: dict[tuple[str, ...], CommandResult]):
    def fake_runner(args, timeout=5):
        key = tuple(args)
        return responses.get(
            key,
            CommandResult(args=key, found=False, error=f"Command not found: {key[0]}"),
        )

    return fake_runner


class FirewallCheckTests(unittest.TestCase):
    def test_ufw_active_reports_ok(self) -> None:
        runner = _runner_from_map(
            {
                ("ufw", "status"): CommandResult(
                    args=("ufw", "status"),
                    found=True,
                    returncode=0,
                    stdout="Status: active\n",
                )
            }
        )
        result = check_firewall(runner=runner)
        self.assertEqual(result.status, Status.OK)
        self.assertIn("ufw", result.finding)

    def test_installed_but_inactive_reports_attention(self) -> None:
        runner = _runner_from_map(
            {
                ("ufw", "status"): CommandResult(
                    args=("ufw", "status"),
                    found=True,
                    returncode=0,
                    stdout="Status: inactive\n",
                ),
                ("firewall-cmd", "--state"): CommandResult(
                    args=("firewall-cmd", "--state"),
                    found=True,
                    returncode=252,
                    stderr="not running\n",
                ),
            }
        )
        result = check_firewall(runner=runner)
        self.assertEqual(result.status, Status.ATTENTION)
        self.assertIn("ufw", result.finding)
        self.assertIn("firewall-cmd", result.finding)

    def test_no_tools_installed_reports_unknown(self) -> None:
        result = check_firewall(runner=_runner_from_map({}))
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("No supported firewall tool", result.finding)

    def test_permission_denied_reports_unknown_not_inactive(self) -> None:
        runner = _runner_from_map(
            {
                ("nft", "list", "ruleset"): CommandResult(
                    args=("nft", "list", "ruleset"),
                    found=True,
                    returncode=1,
                    stderr="Operation not permitted (you must be root)",
                )
            }
        )
        result = check_firewall(runner=runner)
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("nft: unknown", " ".join(result.limitations))

    def test_nft_has_rules_distinguishes_empty_table_from_hook(self) -> None:
        empty_table = """
        table inet filter {
        }
        """
        self.assertFalse(nft_has_rules(empty_table))

        active_ruleset = """
        table inet filter {
            chain input {
                type filter hook input priority 0; policy drop;
            }
        }
        """
        self.assertTrue(nft_has_rules(active_ruleset))


if __name__ == "__main__":
    unittest.main()
