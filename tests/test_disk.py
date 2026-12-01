"""Tests for the standard-library disk space check."""

from __future__ import annotations

import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from linux_security_monitor.checks.disk import (
    MountInfo,
    check_disk,
    parse_mounts,
    select_relevant_mounts,
)
from linux_security_monitor.models import CheckSettings, Status

FakeUsage = namedtuple("FakeUsage", ["total", "used", "free"])


class DiskCheckTests(unittest.TestCase):
    def test_parse_mounts_unescapes_spaces_and_skips_malformed(self) -> None:
        text = (
            "/dev/sda1 /media/My\\040Drive ext4 rw 0 0\n"
            "badline\n"
            "tmpfs /tmp tmpfs rw 0 0\n"
        )
        mounts = parse_mounts(text)
        self.assertEqual(len(mounts), 2)
        self.assertEqual(mounts[0], MountInfo("/dev/sda1", "/media/My Drive", "ext4"))

    def test_select_relevant_mounts_filters_virtual_and_duplicates(self) -> None:
        mounts = [
            MountInfo("proc", "/proc", "proc"),
            MountInfo("tmpfs", "/run", "tmpfs"),
            MountInfo("overlay", "/var/lib/docker/overlay2/abc/merged", "overlay"),
            MountInfo("/dev/sda1", "/", "ext4"),
            MountInfo("/dev/sda1", "/var/snap/bind", "ext4"),
            MountInfo("/dev/sdb1", "/home", "xfs"),
            MountInfo("/dev/sdc1", "/tmp/scratch", "ext4"),
        ]
        selected = select_relevant_mounts(mounts)
        self.assertEqual(
            [item.mountpoint for item in selected],
            ["/", "/home"],
        )

    def test_check_disk_ok_and_attention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = "/mnt/test_root_mp"
            home_dir = "/mnt/test_home_mp"
            mounts_file = Path(tmp) / "mounts"
            mounts_file.write_text(
                f"/dev/sda1 {root_dir} ext4 rw 0 0\n"
                f"/dev/sdb1 {home_dir} ext4 rw 0 0\n",
                encoding="utf-8",
            )

            # Different st_dev values so deduplication treats them as separate disks.
            fake_devs = {root_dir: 100, home_dir: 200}

            def fake_stat(path: str):
                return SimpleNamespace(st_dev=fake_devs[path])

            def fake_usage_ok(path: str):
                return FakeUsage(total=1000, used=500, free=500)

            with mock.patch("linux_security_monitor.checks.disk.os.stat", side_effect=fake_stat):
                ok_result = check_disk(
                    CheckSettings(min_free_percent=15.0),
                    mounts_path=mounts_file,
                    usage_func=fake_usage_ok,
                )
            self.assertEqual(ok_result.status, Status.OK)
            self.assertIn("50.0% free", ok_result.finding)

            def fake_usage_low(path: str):
                if path == home_dir:
                    return FakeUsage(total=1000, used=920, free=80)
                return FakeUsage(total=1000, used=400, free=600)

            with mock.patch("linux_security_monitor.checks.disk.os.stat", side_effect=fake_stat):
                low_result = check_disk(
                    CheckSettings(min_free_percent=15.0),
                    mounts_path=mounts_file,
                    usage_func=fake_usage_low,
                )
            self.assertEqual(low_result.status, Status.ATTENTION)
            self.assertIn("8.0% free", low_result.finding)
            self.assertIn("below the 15.0% free-space threshold", low_result.finding)

    def test_check_disk_handles_unreadable_mounts_file(self) -> None:
        result = check_disk(
            CheckSettings(),
            mounts_path="/nonexistent/mounts/file",
        )
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("Unable to read", result.finding)


if __name__ == "__main__":
    unittest.main()
