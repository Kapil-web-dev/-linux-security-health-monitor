"""Tests for distribution detection and safe command helpers."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from linux_security_monitor.checks import run_all_checks
from linux_security_monitor.models import CheckSettings, Status
from linux_security_monitor.system import (
    CommandResult,
    Distribution,
    authenticate_sudo,
    current_uid,
    detect_distribution,
    is_root,
    is_sudo_allowed_command,
    is_systemd_unavailable_output,
    make_sudo_runner,
    parse_os_release,
    query_systemd_unit,
    read_small_text,
    run_command,
)


class ParseOsReleaseTests(unittest.TestCase):
    def test_parses_standard_os_release(self) -> None:
        sample = """
        # Comment line
        NAME="Ubuntu"
        VERSION_ID="24.04"
        PRETTY_NAME='Ubuntu 24.04.1 LTS'
        ID=ubuntu
        ID_LIKE=debian
        """
        parsed = parse_os_release(sample)
        self.assertEqual(parsed["NAME"], "Ubuntu")
        self.assertEqual(parsed["VERSION_ID"], "24.04")
        self.assertEqual(parsed["PRETTY_NAME"], "Ubuntu 24.04.1 LTS")
        self.assertEqual(parsed["ID"], "ubuntu")
        self.assertEqual(parsed["ID_LIKE"], "debian")

    def test_detect_distribution_handles_missing_file(self) -> None:
        distro = detect_distribution("/nonexistent/path/os-release")
        self.assertEqual(distro.id, "unknown")
        self.assertEqual(distro.family, "unknown")
        self.assertIsNotNone(distro.error)

    def test_detect_distribution_handles_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os_rel = Path(tmp) / "os-release"
            os_rel.write_text("# only comments\n", encoding="utf-8")
            distro = detect_distribution(os_rel)
            self.assertEqual(distro.id, "unknown")
            self.assertIsNotNone(distro.error)

    def test_family_mapping(self) -> None:
        self.assertEqual(
            Distribution(id="kali", name="Kali", version="2026", pretty_name="Kali", id_like=("debian",)).family,
            "debian",
        )
        self.assertEqual(
            Distribution(id="rocky", name="Rocky", version="9", pretty_name="Rocky", id_like=("rhel", "fedora")).family,
            "fedora",
        )
        self.assertEqual(
            Distribution(id="arch", name="Arch", version="", pretty_name="Arch").family,
            "arch",
        )
        self.assertEqual(
            Distribution(id="opensuse-tumbleweed", name="openSUSE", version="", pretty_name="openSUSE", id_like=("suse",)).family,
            "suse",
        )


class CommandHelperTests(unittest.TestCase):
    def test_missing_command_returns_not_found(self) -> None:
        result = run_command(["definitely_not_a_real_binary_xyz_123"])
        self.assertFalse(result.found)
        self.assertFalse(result.ok)
        self.assertIn("Command not found", result.error or "")

    def test_empty_args_returns_error(self) -> None:
        result = run_command([])
        self.assertFalse(result.found)
        self.assertEqual(result.error, "No command was given")

    def test_timeout_is_caught_gracefully(self) -> None:
        with mock.patch("linux_security_monitor.system.find_command", return_value="/bin/echo"):
            with mock.patch(
                "linux_security_monitor.system.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["/bin/echo"], timeout=1),
            ):
                result = run_command(["echo", "hi"], timeout=1)
        self.assertTrue(result.found)
        self.assertIn("timed out", result.error or "")

    def test_permission_error_is_caught_gracefully(self) -> None:
        with mock.patch("linux_security_monitor.system.find_command", return_value="/bin/echo"):
            with mock.patch(
                "linux_security_monitor.system.subprocess.run",
                side_effect=PermissionError("denied"),
            ):
                result = run_command(["echo", "hi"])
        self.assertTrue(result.found)
        self.assertIn("Permission denied", result.error or "")

    def test_read_small_text_handles_missing_and_caps_bytes(self) -> None:
        text, err = read_small_text("/nonexistent/file/abc")
        self.assertIsNone(text)
        self.assertEqual(err, "File not found")

        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "small.txt"
            sample.write_text("abcdefghij", encoding="utf-8")
            text, err = read_small_text(sample, max_bytes=5)
            self.assertEqual(text, "abcde")
            self.assertIsNone(err)

    def test_systemd_unavailable_detection(self) -> None:
        self.assertTrue(
            is_systemd_unavailable_output(
                "System has not been booted with systemd as init system (PID 1). Can't operate."
            )
        )
        self.assertFalse(is_systemd_unavailable_output("inactive"))

    def test_query_systemd_unit_when_not_booted_with_systemd(self) -> None:
        def fake_runner(args, timeout=5):
            return CommandResult(
                args=tuple(args),
                found=True,
                returncode=1,
                stderr="System has not been booted with systemd as init system (PID 1). Can't operate.",
            )

        state = query_systemd_unit("apt-daily-upgrade.timer", runner=fake_runner)
        self.assertEqual(state.active, "unknown")
        self.assertEqual(state.enabled, "unknown")
        self.assertIn("systemd is not running", state.error or "")

    def test_sudo_allowlist_permits_readonly_and_blocks_unsafe_commands(self) -> None:
        self.assertTrue(is_sudo_allowed_command(["nft", "list", "ruleset"]))
        self.assertTrue(is_sudo_allowed_command(["ss", "-tulnp"]))
        self.assertTrue(is_sudo_allowed_command(["sshd", "-T"]))
        self.assertTrue(is_sudo_allowed_command(["cat", "/etc/sudoers"]))
        self.assertTrue(is_sudo_allowed_command(["cat", "/etc/sudoers.d/10-admin"]))
        self.assertTrue(is_sudo_allowed_command(["tail", "-c", "2000000", "/var/log/auth.log"]))

        self.assertFalse(is_sudo_allowed_command(["rm", "-rf", "/"]))
        self.assertFalse(is_sudo_allowed_command(["bash"]))
        self.assertFalse(is_sudo_allowed_command(["cat", "/etc/shadow"]))
        self.assertFalse(is_sudo_allowed_command(["cat", "/etc/sudoers.d/../shadow"]))
        self.assertFalse(is_sudo_allowed_command(["tail", "-c", "100", "/etc/shadow"]))

    def test_authenticate_sudo_and_make_sudo_runner(self) -> None:
        with mock.patch("linux_security_monitor.system.os.geteuid", return_value=1000):
            with mock.patch("linux_security_monitor.system.find_command", return_value="/usr/bin/sudo"):
                with mock.patch(
                    "linux_security_monitor.system.subprocess.run",
                    return_value=SimpleNamespace(returncode=0),
                ) as run_mock:
                    ok, err = authenticate_sudo()
                    self.assertTrue(ok)
                    self.assertIsNone(err)
                    run_mock.assert_called_once()
                    self.assertEqual(run_mock.call_args[0][0], ["/usr/bin/sudo", "-v"])

        sudo_runner = make_sudo_runner()
        with mock.patch("linux_security_monitor.system.os.geteuid", return_value=1000):
            with mock.patch(
                "linux_security_monitor.system.find_command",
                side_effect=lambda name: f"/usr/bin/{name}",
            ):
                with mock.patch(
                    "linux_security_monitor.system.subprocess.run",
                    return_value=SimpleNamespace(returncode=0, stdout="table inet f {}", stderr=""),
                ) as run_mock:
                    res = sudo_runner(["nft", "list", "ruleset"])
                    self.assertTrue(res.ok)
                    self.assertEqual(
                        run_mock.call_args[0][0],
                        ["/usr/bin/sudo", "-n", "/usr/bin/nft", "list", "ruleset"],
                    )

    def test_windows_compatibility_guards(self) -> None:
        with mock.patch("linux_security_monitor.system.os.geteuid", None, create=True):
            self.assertIsNone(current_uid())
            self.assertFalse(is_root())

        with mock.patch("linux_security_monitor.system.platform.system", return_value="Windows"):
            with mock.patch("linux_security_monitor.system.platform.release", return_value="11"):
                with mock.patch("linux_security_monitor.system.platform.platform", return_value="Windows-11"):
                    distro = detect_distribution("/etc/os-release")
                    self.assertEqual(distro.id, "windows")

        fake_disk = mock.Mock(
            return_value=mock.Mock(
                name="Disk space",
                status=Status.OK,
                finding="C:\\ OK",
                explanation="OK",
                limitations=[],
                recommendations=[],
                details={},
            )
        )
        with mock.patch("linux_security_monitor.checks.platform.system", return_value="Windows"):
            with mock.patch("linux_security_monitor.checks.disk.check_disk", fake_disk):
                results = run_all_checks(
                    Distribution("windows", "Windows", "11", "Windows 11"),
                    CheckSettings(),
                )
        self.assertEqual(results[0].status, Status.OK)
        self.assertTrue(all(r.status is Status.NOT_APPLICABLE for r in results[1:]))


if __name__ == "__main__":
    unittest.main()
