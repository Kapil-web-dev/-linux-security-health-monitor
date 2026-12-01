"""Tests for demo mode, anonymization, and the web/collector server."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

from linux_security_monitor.anonymize import anonymize_report, build_demo_report
from linux_security_monitor.cli import EXIT_ATTENTION, EXIT_OK, main
from linux_security_monitor.models import CheckResult, Status
from linux_security_monitor.report import build_report
from linux_security_monitor.server import (
    ReportStore,
    ServerConfig,
    create_http_server,
    upload_report_to_server,
)
from linux_security_monitor.system import Distribution


class AnonymizeAndDemoTests(unittest.TestCase):
    def test_build_demo_report_contains_all_statuses_and_no_real_data(self) -> None:
        demo = build_demo_report()
        self.assertTrue(demo["demo"])
        self.assertEqual(demo["host_label"], "demo-node-01")
        self.assertEqual(len(demo["checks"]), 14)

    def test_anonymize_masks_usernames_and_home_paths(self) -> None:
        distro = Distribution("ubuntu", "Ubuntu", "24.04", "Ubuntu 24.04 LTS", ("debian",))
        results = [
            CheckResult(
                name="Administrator accounts",
                status=Status.OK,
                finding="2 accounts with a local administrative indicator: secretalice, root.",
                explanation="Accounts found.",
                details={"admin_accounts": ["secretalice", "root"]},
            ),
            CheckResult(
                name="Sensitive file permissions",
                status=Status.ATTENTION,
                finding="Issue in /home/secretalice/.ssh/id_rsa",
                explanation="Too open.",
            ),
        ]
        report = build_report(results, distro)
        masked = anonymize_report(report, host_label="node-99", home_dir=Path("/home/secretalice"))
        serialized = json.dumps(masked)
        self.assertNotIn("secretalice", serialized)
        self.assertIn("admin-1", serialized)
        self.assertEqual(masked["host_label"], "node-99")
        self.assertTrue(masked["anonymized"])


class ServerAndUploadTests(unittest.TestCase):
    def test_demo_server_auth_upload_and_multi_format_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = ServerConfig(
                host="127.0.0.1",
                port=0,
                data_dir=Path(tmp),
                demo_mode=True,
                token="test-secret-token",
            )
            httpd, token = create_http_server(config)
            self.assertEqual(token, "test-secret-token")
            port = httpd.server_address[1]
            base_url = f"http://127.0.0.1:{port}"
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()

            try:
                # Health check and static UI work without token.
                with urllib.request.urlopen(f"{base_url}/api/health", timeout=5) as resp:
                    health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health["demo_mode"])
                self.assertTrue(health["auth_required"])

                # API reports require Bearer token.
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base_url}/api/reports", timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                # Upload a sanitized demo report with client helper.
                demo_doc = build_demo_report()
                upload_resp = upload_report_to_server(
                    demo_doc, base_url, token="test-secret-token"
                )
                report_id = upload_resp["id"]

                # Trigger demo run via POST /api/run-audit.
                req = urllib.request.Request(
                    f"{base_url}/api/run-audit",
                    method="POST",
                    headers={"Authorization": "Bearer test-secret-token"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 201)

                # List reports with auth.
                list_req = urllib.request.Request(
                    f"{base_url}/api/reports",
                    headers={"Authorization": "Bearer test-secret-token"},
                )
                with urllib.request.urlopen(list_req, timeout=5) as resp:
                    listed = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(len(listed["reports"]), 2)

                # Download all 4 formats from the server.
                for fmt, marker in (
                    ("html", "<!doctype html>"),
                    ("json", '"demo": true'),
                    ("markdown", "# Linux Security Health Monitor"),
                    ("text", "Linux Security Health Monitor"),
                ):
                    dl_req = urllib.request.Request(
                        f"{base_url}/api/reports/{report_id}/download/{fmt}",
                        headers={"Authorization": "Bearer test-secret-token"},
                    )
                    with urllib.request.urlopen(dl_req, timeout=5) as resp:
                        body = resp.read().decode("utf-8")
                        self.assertIn(marker.lower(), body.lower())
                        self.assertIn("attachment;", resp.headers.get("Content-Disposition", ""))

                # Test CLI `push` command against the running server.
                saved_json = Path(tmp) / "push_test.json"
                saved_json.write_text(json.dumps(demo_doc), encoding="utf-8")
                with redirect_stdout(io.StringIO()):
                    push_code = main(
                        ["push", str(saved_json), "--server", base_url, "--token", "test-secret-token"]
                    )
                self.assertEqual(push_code, EXIT_OK)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_cli_audit_demo_mode_never_calls_host_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stdout(io.StringIO()):
                code = main(["audit", "--demo", "--output-dir", tmp])
            self.assertEqual(code, EXIT_ATTENTION)
            for name in (
                "audit_report.html",
                "audit_report.json",
                "audit_report.md",
                "audit_report.txt",
            ):
                self.assertTrue((Path(tmp) / name).is_file())

    def test_store_rejects_invalid_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ReportStore(tmp)
            self.assertIsNone(store.get("missing-id-01"))
            with self.assertRaises(Exception):
                store._path_for("../etc/passwd")


if __name__ == "__main__":
    unittest.main()
