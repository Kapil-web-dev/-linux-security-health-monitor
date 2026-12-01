"""Tests for the automatic security updates check."""

from __future__ import annotations

import unittest
from pathlib import Path

from linux_security_monitor.checks.updates import (
    APT_AUTO_CONFIG,
    DNF_AUTO_CONFIG,
    check_updates,
    parse_apt_unattended_upgrade,
    parse_dnf_apply_updates,
)
from linux_security_monitor.models import Status
from linux_security_monitor.system import CommandResult, Distribution


def _ubuntu() -> Distribution:
    return Distribution(
        id="ubuntu",
        name="Ubuntu",
        version="24.04",
        pretty_name="Ubuntu 24.04 LTS",
        id_like=("debian",),
    )


def _fedora() -> Distribution:
    return Distribution(
        id="fedora",
        name="Fedora Linux",
        version="41",
        pretty_name="Fedora Linux 41",
    )


class UpdateCheckTests(unittest.TestCase):
    def test_parsers(self) -> None:
        apt_text = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
        self.assertEqual(parse_apt_unattended_upgrade(apt_text), "1")

        dnf_text = "[commands]\napply_updates = yes\n[emitters]\n"
        self.assertEqual(parse_dnf_apply_updates(dnf_text), "yes")

    def test_apt_enabled_and_installed_is_ok(self) -> None:
        def fake_reader(path: Path):
            if path == APT_AUTO_CONFIG:
                return 'APT::Periodic::Unattended-Upgrade "1";\n', None
            return None, "File not found"

        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("dpkg-query", "-W"):
                return CommandResult(key, True, 0, stdout="install ok installed")
            if key[:2] == ("systemctl", "is-active"):
                return CommandResult(key, True, 0, stdout="active\n")
            if key[:2] == ("systemctl", "is-enabled"):
                return CommandResult(key, True, 0, stdout="enabled\n")
            return CommandResult(key, False)

        result = check_updates(_ubuntu(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.OK)

    def test_apt_disabled_needs_attention(self) -> None:
        def fake_reader(path: Path):
            return 'APT::Periodic::Unattended-Upgrade "0";\n', None

        def fake_runner(args, timeout=5):
            return CommandResult(tuple(args), False)

        result = check_updates(_ubuntu(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.ATTENTION)

    def test_apt_missing_package_is_unknown(self) -> None:
        def fake_reader(path: Path):
            return 'APT::Periodic::Unattended-Upgrade "1";\n', None

        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("dpkg-query", "-W"):
                return CommandResult(key, True, 1, stdout="unknown ok not-installed")
            return CommandResult(key, False)

        result = check_updates(_ubuntu(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.UNKNOWN)

    def test_dnf_enabled_with_enabled_timer_is_ok(self) -> None:
        def fake_reader(path: Path):
            if path == DNF_AUTO_CONFIG:
                return "[commands]\napply_updates = yes\n", None
            return None, "File not found"

        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("rpm", "-q"):
                return CommandResult(key, True, 0, stdout="dnf-automatic-4.18.0\n")
            if key[:2] == ("systemctl", "is-active"):
                return CommandResult(key, True, 0, stdout="active\n")
            if key[:2] == ("systemctl", "is-enabled"):
                return CommandResult(key, True, 0, stdout="enabled\n")
            return CommandResult(key, False)

        result = check_updates(_fedora(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.OK)

    def test_dnf_enabled_with_disabled_timer_needs_attention(self) -> None:
        def fake_reader(path: Path):
            return "[commands]\napply_updates = yes\n", None

        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("rpm", "-q"):
                return CommandResult(key, True, 0, stdout="dnf-automatic-4.18.0\n")
            if key[:2] == ("systemctl", "is-active"):
                return CommandResult(key, True, 3, stdout="inactive\n")
            if key[:2] == ("systemctl", "is-enabled"):
                return CommandResult(key, True, 1, stdout="disabled\n")
            return CommandResult(key, False)

        result = check_updates(_fedora(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.ATTENTION)

    def test_unsupported_distro_reports_unknown(self) -> None:
        arch = Distribution(id="arch", name="Arch Linux", version="", pretty_name="Arch Linux")
        result = check_updates(arch)
        self.assertEqual(result.status, Status.UNKNOWN)

    def test_apt_not_installed_and_no_config_needs_attention(self) -> None:
        def fake_reader(path: Path):
            return None, "File not found"

        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("dpkg-query", "-W"):
                return CommandResult(key, True, 1, stderr="dpkg-query: no packages found matching unattended-upgrades")
            if key[:2] == ("apt-config", "dump"):
                return CommandResult(key, True, 0, stdout="")
            return CommandResult(key, False)

        result = check_updates(_ubuntu(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.ATTENTION)
        self.assertIn("not installed", result.finding)
        self.assertTrue(result.recommendations)

    def test_apt_config_dump_fallback_detects_enabled_setting(self) -> None:
        def fake_reader(path: Path):
            return None, "File not found"

        def fake_runner(args, timeout=5):
            key = tuple(args)
            if key[:2] == ("apt-config", "dump"):
                return CommandResult(key, True, 0, stdout='APT::Periodic::Unattended-Upgrade "1";\n')
            if key[:2] == ("dpkg-query", "-W"):
                return CommandResult(key, True, 0, stdout="install ok installed")
            if key[:2] == ("systemctl", "is-active"):
                return CommandResult(key, True, 0, stdout="active\n")
            if key[:2] == ("systemctl", "is-enabled"):
                return CommandResult(key, True, 0, stdout="enabled\n")
            return CommandResult(key, False)

        result = check_updates(_ubuntu(), runner=fake_runner, reader=fake_reader)
        self.assertEqual(result.status, Status.OK)
        self.assertEqual(result.details["config"], "apt-config dump APT::Periodic")


if __name__ == "__main__":
    unittest.main()
