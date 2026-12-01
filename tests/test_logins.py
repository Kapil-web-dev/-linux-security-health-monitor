"""Tests for privacy-preserving failed-login summaries."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from linux_security_monitor.checks.logins import (
    analyze_log_text,
    check_failed_logins,
    parse_log_timestamp,
    tail_text,
)
from linux_security_monitor.models import CheckSettings, Status
from linux_security_monitor.system import CommandResult


class LoginLogTests(unittest.TestCase):
    def test_parse_iso_and_syslog_timestamps(self) -> None:
        now = datetime(2026, 1, 2, 12, 0, 0, tzinfo=timezone.utc)
        iso_dt = parse_log_timestamp(
            "2026-01-02T11:30:00+00:00 host sshd[1]: Failed password for alice from 192.0.2.10 port 22",
            now,
        )
        self.assertIsNotNone(iso_dt)
        assert iso_dt is not None
        self.assertEqual(iso_dt.year, 2026)

        # December entry parsed in early January rolls back to previous year.
        dec_dt = parse_log_timestamp(
            "Dec 31 23:00:00 host sshd[1]: Failed password for bob from 192.0.2.11 port 22",
            now,
        )
        self.assertIsNotNone(dec_dt)
        assert dec_dt is not None
        self.assertEqual(dec_dt.year, 2025)

        self.assertIsNone(parse_log_timestamp("not-a-timestamp Failed password", now))

    def test_analyze_log_text_counts_without_retaining_personal_data(self) -> None:
        now = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
        recent = (now - timedelta(hours=2)).isoformat()
        older = (now - timedelta(hours=48)).isoformat()
        sample = "\n".join(
            [
                f"{recent} host sshd[10]: Failed password for secret_user from 203.0.113.55 port 2222 ssh2",
                f"{recent} host sshd[11]: Failed publickey for secret_user from 203.0.113.55 port 2222 ssh2",
                f"{older} host sshd[12]: Failed password for older_user from 203.0.113.99 port 2222 ssh2",
                "badstamp host sudo: pam_unix(sudo:auth): authentication failure; user=secret_user",
            ]
        )
        analysis = analyze_log_text(sample, now=now, window_hours=24)
        self.assertEqual(analysis.recent, 2)
        self.assertEqual(analysis.older, 1)
        self.assertEqual(analysis.undated, 1)
        self.assertEqual(analysis.failed_total, 4)

    def test_tail_text_drops_partial_first_line_when_truncated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "auth.log"
            log_file.write_text("first-line\nsecond-line\nthird-line\n", encoding="utf-8")
            tail = tail_text(log_file, max_bytes=20)
            self.assertTrue(tail.truncated)
            self.assertIsNotNone(tail.text)
            self.assertFalse((tail.text or "").startswith("ond-line"))

    def test_check_failed_logins_privacy_and_thresholds(self) -> None:
        now = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
        stamp = (now - timedelta(hours=1)).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "auth.log"
            lines = [
                f"{stamp} host sshd[1]: Failed password for sensitive_alice from 198.51.100.42 port 5555"
                for _ in range(5)
            ]
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok_res = check_failed_logins(
                CheckSettings(failed_login_hours=24, failed_login_threshold=10),
                now=now,
                log_paths=[log_file],
            )
            self.assertEqual(ok_res.status, Status.OK)
            serialized = json.dumps(ok_res.to_dict())
            self.assertNotIn("sensitive_alice", serialized)
            self.assertNotIn("198.51.100.42", serialized)

            attn_res = check_failed_logins(
                CheckSettings(failed_login_hours=24, failed_login_threshold=5),
                now=now,
                log_paths=[log_file],
            )
            self.assertEqual(attn_res.status, Status.ATTENTION)

    def test_undated_entries_report_unknown(self) -> None:
        now = datetime(2026, 5, 10, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "auth.log"
            log_file.write_text("UNPARSEABLE Failed password for bob\n", encoding="utf-8")
            result = check_failed_logins(
                CheckSettings(failed_login_hours=24, failed_login_threshold=10),
                now=now,
                log_paths=[log_file],
            )
            self.assertEqual(result.status, Status.UNKNOWN)
            self.assertEqual(result.details["unparsed_failures"], 1)

    def test_journal_permission_hint_reports_unknown(self) -> None:
        def fake_runner(args, timeout=10):
            return CommandResult(
                args=tuple(args),
                found=True,
                returncode=0,
                stdout="",
                stderr="Hint: You are currently not seeing messages from other users and the system.\n",
            )

        result = check_failed_logins(
            CheckSettings(),
            runner=fake_runner,
            log_paths=[Path("/nonexistent/auth.log")],
        )
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("insufficient permissions", " ".join(result.limitations).lower())


if __name__ == "__main__":
    unittest.main()
