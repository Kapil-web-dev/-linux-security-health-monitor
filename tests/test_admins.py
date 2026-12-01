"""Tests for administrator-account discovery."""

from __future__ import annotations

import unittest
from pathlib import Path

from linux_security_monitor.checks.admins import (
    GROUP_FILE,
    PASSWD_FILE,
    check_admins,
    collect_admin_accounts,
    parse_group_file,
    parse_passwd_file,
)
from linux_security_monitor.models import Status


class AdminCheckTests(unittest.TestCase):
    def test_parses_group_and_passwd_without_sensitive_fields(self) -> None:
        groups = parse_group_file("sudo:x:27:alex,sam\nwheel:x:10:\n")
        users = parse_passwd_file(
            "root:x:0:0:Root:/root:/bin/bash\n"
            "pat:x:1001:27:Pat User:/home/pat:/bin/bash\n"
        )
        admins, counts = collect_admin_accounts(groups, users)
        self.assertEqual(admins, ["alex", "pat", "root", "sam"])
        self.assertEqual(counts["sudo"], 3)
        self.assertEqual(counts["wheel"], 0)

    def test_check_admins_ok_and_no_shadow_access(self) -> None:
        opened: list[Path] = []

        def fake_reader(path: Path):
            opened.append(path)
            if path == GROUP_FILE:
                return "sudo:x:27:student\n", None
            if path == PASSWD_FILE:
                return "root:x:0:0::/root:/bin/bash\nstudent:x:1000:1000::/home/student:/bin/bash\n", None
            return None, "unexpected"

        result = check_admins(reader=fake_reader)
        self.assertEqual(result.status, Status.OK)
        self.assertEqual(result.details["admin_accounts"], ["root", "student"])
        self.assertNotIn(Path("/etc/shadow"), opened)
        self.assertNotIn("/home/student", str(result.to_dict()))

    def test_check_admins_missing_groups_returns_unknown(self) -> None:
        def fake_reader(path: Path):
            if path == GROUP_FILE:
                return "users:x:100:student\n", None
            return "student:x:1000:100::/home/student:/bin/bash\n", None

        result = check_admins(reader=fake_reader)
        self.assertEqual(result.status, Status.UNKNOWN)
        self.assertIn("Neither a sudo nor a wheel", result.finding)

    def test_check_admins_unreadable_file_returns_unknown(self) -> None:
        def fake_reader(path: Path):
            return None, "Permission denied"

        result = check_admins(reader=fake_reader)
        self.assertEqual(result.status, Status.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
