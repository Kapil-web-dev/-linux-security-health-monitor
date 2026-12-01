"""Tests for the read-only SSH server check."""

from __future__ import annotations

import unittest

from linux_security_monitor.checks.ssh import check_ssh
from linux_security_monitor.models import Status
from linux_security_monitor.system import CommandResult


class SshCheckTests(unittest.TestCase):
    def test_not_installed_reports_not_applicable(self) -> None:
        result = check_ssh(finder=lambda name: None)
        self.assertEqual(result.status, Status.NOT_APPLICABLE)
        self.assertIn("does not appear to be installed", result.finding)

    def test_active_unit_reports_ok(self) -> None:
        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key == ("systemctl", "is-active", "ssh"):
                return CommandResult(key, True, 0, stdout="active\n")
            if key == ("systemctl", "is-active", "sshd"):
                return CommandResult(key, True, 3, stdout="inactive\n")
            if key == ("pgrep", "-x", "sshd"):
                return CommandResult(key, True, 0, stdout="1234\n")
            return CommandResult(key, False)

        result = check_ssh(runner=fake_runner, finder=lambda name: "/usr/sbin/sshd")
        self.assertEqual(result.status, Status.OK)
        self.assertIn("active", result.finding)

    def test_inactive_unit_and_no_process_reports_ok_inactive(self) -> None:
        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("systemctl", "is-active"):
                return CommandResult(key, True, 3, stdout="inactive\n")
            if key == ("pgrep", "-x", "sshd"):
                return CommandResult(key, True, 1, stdout="")
            return CommandResult(key, False)

        result = check_ssh(runner=fake_runner, finder=lambda name: "/usr/sbin/sshd")
        self.assertEqual(result.status, Status.OK)
        self.assertIn("not active", result.finding)

    def test_non_systemd_environment_uses_pgrep_gracefully(self) -> None:
        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("systemctl", "is-active"):
                return CommandResult(
                    key,
                    True,
                    1,
                    stderr="System has not been booted with systemd as init system (PID 1). Can't operate.",
                )
            if key == ("pgrep", "-x", "sshd"):
                return CommandResult(key, True, 1, stdout="")
            return CommandResult(key, False)

        result = check_ssh(runner=fake_runner, finder=lambda name: "/usr/sbin/sshd")
        self.assertEqual(result.status, Status.OK)
        self.assertIn("no running sshd process", result.finding)

    def test_unable_to_determine_reports_unknown(self) -> None:
        def fake_runner(args, timeout=5):
            return CommandResult(tuple(args), False)

        result = check_ssh(runner=fake_runner, finder=lambda name: "/usr/sbin/sshd")
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("unclear", result.finding)


if __name__ == "__main__":
    unittest.main()
