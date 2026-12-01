"""Tests for text/JSON/HTML reporting, HTML escaping, and CLI exit codes."""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from linux_security_monitor.cli import EXIT_ATTENTION, EXIT_ERROR, EXIT_OK, main
from linux_security_monitor.models import CheckResult, Status
from linux_security_monitor.report import (
    ReportWriteError,
    build_report,
    render_html,
    render_json,
    render_markdown,
    render_text,
    write_all_reports,
    write_report,
)
from linux_security_monitor.system import Distribution


class ReportTests(unittest.TestCase):
    def _sample_distro(self) -> Distribution:
        return Distribution(
            id="ubuntu",
            name="Ubuntu",
            version="24.04",
            pretty_name='Ubuntu <script>alert("x")</script>',
            id_like=("debian",),
        )

    def test_html_escapes_all_untrusted_fields(self) -> None:
        results = [
            CheckResult(
                name="Disk <space>",
                status=Status.ATTENTION,
                finding='<img src=x onerror="alert(1)">',
                explanation="Why <b>matters</b>",
                limitations=["Limit <script>bad()</script>"],
            ),
            CheckResult(
                name="SSH server",
                status=Status.NOT_APPLICABLE,
                finding="Not installed",
                explanation="No sshd found",
            ),
        ]
        report = build_report(
            results,
            self._sample_distro(),
            generated_at=datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc),
        )
        html_out = render_html(report)
        self.assertNotIn("<script>alert", html_out)
        self.assertNotIn("<img src=x", html_out)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", html_out)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", html_out)
        self.assertIn("not a penetration test", html_out.lower())

        parsed = json.loads(render_json(report))
        self.assertEqual(parsed["summary"]["overall"], "Needs attention")
        self.assertEqual(parsed["summary"]["counts"]["Not applicable"], 1)

        text_out = render_text(report)
        self.assertIn("[Needs attention]", text_out)
        self.assertIn("[Not applicable]", text_out)

        md_out = render_markdown(report)
        self.assertIn("# Linux Security Health Monitor — Audit Report", md_out)
        self.assertIn("Needs attention", md_out)

    def test_write_all_reports_exports_four_formats(self) -> None:
        results = [
            CheckResult(
                "Disk space",
                Status.OK,
                "Disk OK",
                "Plenty of space.",
                recommendations=[],
            ),
            CheckResult(
                "Firewall",
                Status.ATTENTION,
                "Inactive",
                "No firewall detected.",
                recommendations=["Enable ufw or nftables."],
            ),
        ]
        report = build_report(
            results,
            Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",)),
            generated_at=datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(report["summary"]["score_percent"], 50.0)
        with tempfile.TemporaryDirectory() as tmp:
            saved = write_all_reports(report, Path(tmp) / "out")
            self.assertEqual(set(saved.keys()), {"html", "json", "markdown", "text"})
            for path in saved.values():
                self.assertTrue(path.is_file())
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_write_report_sets_0600_and_rejects_bad_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.json"
            saved = write_report(out_path, "{}\n")
            self.assertEqual(stat.S_IMODE(os.stat(saved).st_mode), 0o600)

            with self.assertRaises(ReportWriteError):
                write_report(Path(tmp) / "missing_dir" / "report.json", "{}\n")

            link = Path(tmp) / "link.json"
            os.symlink(out_path, link)
            with self.assertRaises(ReportWriteError):
                write_report(link, "{}\n")


class CliTests(unittest.TestCase):
    def test_cli_check_exit_codes_and_output_files(self) -> None:
        distro = Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",))
        ok_results = [
            CheckResult("Disk space", Status.OK, "Disk OK", "Explanation"),
        ]
        attn_results = [
            CheckResult("Firewall", Status.ATTENTION, "Inactive", "Explanation"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"

            with mock.patch("linux_security_monitor.cli.detect_distribution", return_value=distro):
                with mock.patch("linux_security_monitor.cli.run_all_checks", return_value=ok_results):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        code = main(["check", "--format", "json", "--output", str(json_path)])
                    self.assertEqual(code, EXIT_OK)
                    self.assertTrue(json_path.is_file())

                with mock.patch("linux_security_monitor.cli.run_all_checks", return_value=attn_results):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        code = main(["check", "--format", "html", "--output", str(html_path)])
                    self.assertEqual(code, EXIT_ATTENTION)
                    self.assertTrue(html_path.is_file())
                    self.assertIn("<!doctype html>", html_path.read_text(encoding="utf-8").lower())

                    audit_dir = Path(tmp) / "audit_bundle"
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        audit_code = main(["audit", "--output-dir", str(audit_dir)])
                    self.assertEqual(audit_code, EXIT_ATTENTION)
                    for filename in (
                        "audit_report.html",
                        "audit_report.json",
                        "audit_report.md",
                        "audit_report.txt",
                    ):
                        self.assertTrue((audit_dir / filename).is_file())

    def test_cli_integrity_baseline_and_compare_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp) / "docs"
            docs.mkdir()
            sample = docs / "note.txt"
            sample.write_text("hello", encoding="utf-8")
            baseline = Path(tmp) / "baseline.json"

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["integrity", "baseline", "--path", str(docs), "--output", str(baseline)]),
                    EXIT_OK,
                )

            # Second baseline without --overwrite returns EXIT_ERROR (2).
            with redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main(["integrity", "baseline", "--path", str(docs), "--output", str(baseline)]),
                    EXIT_ERROR,
                )

            # Matching compare returns EXIT_OK (0).
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["integrity", "compare", "--path", str(docs), "--baseline", str(baseline)]),
                    EXIT_OK,
                )

            # Changed file causes EXIT_ATTENTION (1).
            sample.write_text("tampered", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["integrity", "compare", "--path", str(docs), "--baseline", str(baseline)]),
                    EXIT_ATTENTION,
                )

            # Missing path returns EXIT_ERROR (2) without traceback.
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(["integrity", "baseline", "--path", str(Path(tmp) / "nope"), "--output", str(baseline)])
            self.assertEqual(code, EXIT_ERROR)
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_cli_use_sudo_auth_failure_and_success(self) -> None:
        with mock.patch("linux_security_monitor.cli.authenticate_sudo", return_value=(False, "cancelled")):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(["check", "--use-sudo"])
            self.assertEqual(code, EXIT_ERROR)
            self.assertIn("cancelled", stderr.getvalue())

        distro = Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",))
        ok_results = [CheckResult("Firewall", Status.OK, "Active", "Explanation")]
        with mock.patch("linux_security_monitor.cli.authenticate_sudo", return_value=(True, None)):
            with mock.patch("linux_security_monitor.cli.make_sudo_runner", return_value="RUNNER"):
                with mock.patch("linux_security_monitor.cli.detect_distribution", return_value=distro):
                    with mock.patch("linux_security_monitor.cli.run_all_checks", return_value=ok_results) as run_mock:
                        with redirect_stdout(io.StringIO()):
                            code = main(["check", "--use-sudo"])
                        self.assertEqual(code, EXIT_OK)
                        self.assertTrue(run_mock.call_args[0][1].use_sudo)
                        self.assertEqual(run_mock.call_args[1]["runner"], "RUNNER")


if __name__ == "__main__":
    unittest.main()
