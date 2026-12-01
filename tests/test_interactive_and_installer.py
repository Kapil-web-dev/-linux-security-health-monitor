"""Tests for the interactive CLI shell, doctor command, and user-local installer."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from linux_security_monitor.cli import EXIT_OK, main
from linux_security_monitor.doctor import format_doctor_report
from linux_security_monitor.interactive import SecurityMonitorShell, run_interactive
from linux_security_monitor.models import CheckResult, Status
from linux_security_monitor.system import Distribution


class InteractiveAndDoctorTests(unittest.TestCase):
    def test_doctor_report_outputs_environment_summary(self) -> None:
        distro = Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",))
        report = format_doctor_report(
            distro=distro,
            finder=lambda cmd: f"/usr/bin/{cmd}" if cmd == "ufw" else None,
            euid=1000,
        )
        self.assertIn("Environment Doctor", report)
        self.assertIn("non-root read-only mode", report)
        self.assertIn("/usr/bin/ufw", report)
        self.assertIn("not found", report)

    def test_cli_doctor_and_no_arg_interactive(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["doctor"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Environment Doctor", stdout.getvalue())

        with mock.patch("linux_security_monitor.cli.run_interactive", return_value=0) as patched:
            self.assertEqual(main([]), EXIT_OK)
            patched.assert_called_once()

    def test_interactive_slash_commands_workflow(self) -> None:
        distro = Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",))
        fake_results = [
            CheckResult("Disk space", Status.OK, "Disk OK", "Plenty of room."),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp) / "docs"
            docs.mkdir()
            sample = docs / "file.txt"
            sample.write_text("hello", encoding="utf-8")
            baseline = Path(tmp) / "baseline.json"
            report_file = Path(tmp) / "report.json"

            commands = "\n".join(
                [
                    "/help",
                    "/config",
                    "/config min-free 20",
                    "/check",
                    "/status",
                    f"/report json {report_file}",
                    f"/audit {Path(tmp) / 'audit_bundle'}",
                    f"/baseline {docs} {baseline}",
                    f"/compare {docs} {baseline}",
                    "/doctor",
                    "/exit",
                ]
            ) + "\n"

            stdin = io.StringIO(commands)
            stdout = io.StringIO()
            with mock.patch(
                "linux_security_monitor.interactive.run_all_checks",
                return_value=fake_results,
            ):
                shell = SecurityMonitorShell(stdin=stdin, stdout=stdout, distro=distro)
                code = 0
                shell.cmdloop()

            self.assertEqual(code, 0)
            output = stdout.getvalue()
            self.assertIn("Updated min-free to 20.", output)
            self.assertIn("[OK] Disk space", output)
            self.assertIn("Report saved:", output)
            self.assertIn("Saved downloadable audit reports", output)
            self.assertIn("Integrity baseline created.", output)
            self.assertIn("No content changes detected.", output)
            self.assertIn("Environment Doctor", output)
            self.assertIn("Goodbye.", output)

            saved_json = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(saved_json["summary"]["overall"], "OK")

    def test_run_interactive_handles_eof(self) -> None:
        distro = Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",))
        stdin = io.StringIO("")
        stdout = io.StringIO()
        code = run_interactive(stdin=stdin, stdout=stdout, distro=distro)
        self.assertEqual(code, 0)
        self.assertIn("Goodbye.", stdout.getvalue())


class InstallerScriptTests(unittest.TestCase):
    def test_install_and_uninstall_in_temp_prefix(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["LSHM_INSTALL_DIR"] = tmp

            install_proc = subprocess.run(
                [str(repo_root / "install.sh")],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(install_proc.returncode, 0, msg=install_proc.stderr)

            lshm_bin = Path(tmp) / "bin" / "lshm"
            long_bin = Path(tmp) / "bin" / "linux-security-monitor"
            self.assertTrue(lshm_bin.is_file())
            self.assertTrue(long_bin.is_file())

            # Run the installed launcher directly from outside the repo.
            version_proc = subprocess.run(
                [str(lshm_bin), "--version"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(version_proc.returncode, 0, msg=version_proc.stderr)
            self.assertIn("Linux Security Health Monitor", version_proc.stdout)

            doctor_proc = subprocess.run(
                [str(lshm_bin), "doctor"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(doctor_proc.returncode, 0, msg=doctor_proc.stderr)
            self.assertIn("Environment Doctor", doctor_proc.stdout)

            uninstall_proc = subprocess.run(
                [str(repo_root / "uninstall.sh")],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(uninstall_proc.returncode, 0, msg=uninstall_proc.stderr)
            self.assertFalse(lshm_bin.exists())
            self.assertFalse(long_bin.exists())
            self.assertFalse((Path(tmp) / "share" / "linux-security-monitor").exists())

    def test_piped_install_from_tarball_url(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "lshm.tar.gz"
            with tarfile.open(tar_path, "w:gz") as archive:
                archive.add(
                    repo_root / "linux_security_monitor",
                    arcname="-linux-security-health-monitor-main/linux_security_monitor",
                    filter=lambda ti: None if "__pycache__" in ti.name else ti,
                )

            prefix = Path(tmp) / "prefix"
            env = os.environ.copy()
            env["LSHM_INSTALL_DIR"] = str(prefix)
            env["LSHM_TARBALL_URL"] = tar_path.as_uri()

            install_script = (repo_root / "install.sh").read_text(encoding="utf-8")
            self.assertNotIn('if [ "${LSHM_REPO}" = "${DEFAULT_REPO}" ]', install_script)
            proc = subprocess.run(
                ["sh", "-s"],
                input=install_script,
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            lshm_bin = prefix / "bin" / "lshm"
            self.assertTrue(lshm_bin.is_file())
            ver = subprocess.run(
                [str(lshm_bin), "--version"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver.returncode, 0, msg=ver.stderr)
            self.assertIn("Linux Security Health Monitor", ver.stdout)


if __name__ == "__main__":
    unittest.main()
