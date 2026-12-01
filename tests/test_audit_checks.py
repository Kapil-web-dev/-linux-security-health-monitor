"""Tests for the six expanded read-only security audit checks."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from linux_security_monitor.checks.mac import APPARMOR_ENABLED_PATH, SELINUX_ENFORCE_PATH, check_mac
from linux_security_monitor.checks.path_hygiene import check_privilege_hygiene, inspect_passwd_hygiene, inspect_path_entries
from linux_security_monitor.checks.permissions import check_file_permissions
from linux_security_monitor.checks.ports import check_listening_ports, parse_proc_net, parse_ss_output
from linux_security_monitor.checks.services import check_failed_services
from linux_security_monitor.checks.ssh_config import check_ssh_config, parse_sshd_options
from linux_security_monitor.checks.sudo_policy import check_sudo_policy
from linux_security_monitor.checks.sysctl_hardening import SysctlRule, check_sysctl_hardening
from linux_security_monitor.models import Status
from linux_security_monitor.system import CommandResult


class MacCheckTests(unittest.TestCase):
    def test_apparmor_enforcing_reports_ok(self) -> None:
        def reader(path: Path):
            if path == APPARMOR_ENABLED_PATH:
                return "Y\n", None
            return None, "missing"

        res = check_mac(runner=lambda args, timeout=5: CommandResult(tuple(args), False), reader=reader)
        self.assertEqual(res.status, Status.OK)
        self.assertIn("AppArmor", res.finding)

    def test_selinux_permissive_needs_attention(self) -> None:
        def reader(path: Path):
            if path == SELINUX_ENFORCE_PATH:
                return "0\n", None
            return None, "missing"

        res = check_mac(runner=lambda args, timeout=5: CommandResult(tuple(args), False), reader=reader)
        self.assertEqual(res.status, Status.ATTENTION)
        self.assertIn("permissive", res.finding)


class SysctlHardeningTests(unittest.TestCase):
    def test_all_expected_vs_weak_values(self) -> None:
        rules = (
            SysctlRule("kernel.randomize_va_space", Path("/p/aslr"), ("2",), "ASLR", "impact"),
            SysctlRule("kernel.dmesg_restrict", Path("/p/dmesg"), ("1",), "dmesg", "impact"),
        )
        ok_res = check_sysctl_hardening(
            reader=lambda p: ("2\n" if p.name == "aslr" else "1\n", None),
            rules=rules,
        )
        self.assertEqual(ok_res.status, Status.OK)

        weak_res = check_sysctl_hardening(
            reader=lambda p: ("2\n" if p.name == "aslr" else "0\n", None),
            rules=rules,
        )
        self.assertEqual(weak_res.status, Status.ATTENTION)
        self.assertTrue(weak_res.recommendations)


class ListeningPortsTests(unittest.TestCase):
    def test_parses_ss_and_flags_risky_exposed_port(self) -> None:
        sample_ss = (
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "tcp   LISTEN 0      128    127.0.0.1:5432      0.0.0.0:*\n"
            "tcp   LISTEN 0      128    0.0.0.0:23          0.0.0.0:*\n"
        )
        sockets = parse_ss_output(sample_ss)
        self.assertEqual(len(sockets), 2)

        res = check_listening_ports(
            runner=lambda args, timeout=5: CommandResult(tuple(args), True, 0, stdout=sample_ss)
        )
        self.assertEqual(res.status, Status.ATTENTION)
        self.assertIn("Telnet", res.finding)

    def test_proc_net_fallback(self) -> None:
        # 0100007F:0016 -> 127.0.0.1:22 in state 0A (LISTEN)
        proc_tcp = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
        )
        parsed = parse_proc_net("tcp", proc_tcp)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].address, "127.0.0.1")
        self.assertEqual(parsed[0].port, 22)
        self.assertEqual(parsed[0].exposure, "loopback")

        res = check_listening_ports(
            runner=lambda args, timeout=5: CommandResult(tuple(args), False),
            reader=lambda p: (proc_tcp, None) if p.name == "tcp" else (None, "missing"),
        )
        self.assertEqual(res.status, Status.OK)
        self.assertIn("loopback-only", res.finding)


class SshConfigTests(unittest.TestCase):
    def test_ssh_config_hardening_detection(self) -> None:
        cfg = "PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords no\n"
        parsed = parse_sshd_options(cfg)
        self.assertEqual(parsed["permitrootlogin"], "yes")

        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "sshd_config"
            cfg_file.write_text(cfg, encoding="utf-8")
            res = check_ssh_config(
                config_path=cfg_file,
                dropin_dir=Path(tmp) / "none.d",
                finder=lambda name: "/usr/sbin/sshd",
            )
            self.assertEqual(res.status, Status.ATTENTION)
            self.assertIn("PermitRootLogin", res.finding)

            cfg_file.write_text(
                "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nX11Forwarding no\n",
                encoding="utf-8",
            )
            ok_res = check_ssh_config(
                config_path=cfg_file,
                dropin_dir=Path(tmp) / "none.d",
                finder=lambda name: "/usr/sbin/sshd",
            )
            self.assertEqual(ok_res.status, Status.OK)


class PermissionsAndHygieneTests(unittest.TestCase):
    def test_ssh_permissions_flag_world_readable_private_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(mode=0o700)
            priv = ssh_dir / "id_ed25519"
            priv.write_text("DUMMY", encoding="utf-8")
            os.chmod(priv, 0o644)

            uid = os.geteuid()

            def fake_stat(path: Path):
                if str(path).startswith("/etc/"):
                    return SimpleNamespace(st_mode=0o100640 if "shadow" in str(path) else 0o100644, st_uid=0)
                return os.stat(path)

            res = check_file_permissions(home_dir=home, uid=uid, stat_fn=fake_stat)
            self.assertEqual(res.status, Status.ATTENTION)
            self.assertIn("id_ed25519", res.finding)

    def test_ssh_permissions_handles_unmapped_user_namespace_uid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            uid_map = Path(tmp) / "uid_map"
            uid_map.write_text("      1000       1000          1\n", encoding="utf-8")

            def fake_stat(path: Path):
                if str(path).startswith("/etc/"):
                    mode = 0o100440 if ("shadow" in str(path) or "sudoers" in str(path)) else 0o100644
                    return SimpleNamespace(st_mode=mode, st_uid=65534)
                raise FileNotFoundError(str(path))

            res = check_file_permissions(
                home_dir=Path(tmp),
                uid=1000,
                stat_fn=fake_stat,
                uid_map_path=uid_map,
            )
            self.assertEqual(res.status, Status.OK)
            self.assertIn("overflow UID 65534", " ".join(res.limitations))

    def test_path_and_passwd_hygiene(self) -> None:
        issues = inspect_path_entries("/usr/bin:.:/bin", stat_fn=lambda p: SimpleNamespace(st_mode=0o040755))
        self.assertTrue(issues)

        extra_uid0, empty_pw = inspect_passwd_hygiene("root:x:0:0::/root:/bin/bash\ntooor::0:0::/root:/bin/sh\n")
        self.assertEqual(extra_uid0, ["tooor"])
        self.assertEqual(empty_pw, ["tooor"])

        with tempfile.TemporaryDirectory() as tmp:
            pw = Path(tmp) / "passwd"
            pw.write_text("root:x:0:0::/root:/bin/bash\n", encoding="utf-8")
            res = check_privilege_hygiene(
                path_env="/usr/bin:/bin",
                passwd_path=pw,
                stat_fn=lambda p: SimpleNamespace(st_mode=0o040755),
            )
            self.assertEqual(res.status, Status.OK)


class SudoPolicyAndServicesTests(unittest.TestCase):
    def test_sudo_policy_ok_attention_and_unknown(self) -> None:
        unknown_res = check_sudo_policy(
            sudoers_path=Path("/nonexistent/sudoers"),
            dropin_dir=Path("/nonexistent/sudoers.d"),
            reader=lambda p: (None, "Permission denied"),
            runner=lambda args, timeout=5: CommandResult(tuple(args), False),
            privileged=False,
        )
        self.assertEqual(unknown_res.status, Status.UNKNOWN)

        with tempfile.TemporaryDirectory() as tmp:
            sudoers = Path(tmp) / "sudoers"
            drop_dir = Path(tmp) / "sudoers.d"
            drop_dir.mkdir()
            sudoers.write_text("%sudo ALL=(ALL:ALL) ALL\n", encoding="utf-8")
            ok_res = check_sudo_policy(sudoers_path=sudoers, dropin_dir=drop_dir)
            self.assertEqual(ok_res.status, Status.OK)

            (drop_dir / "nopass").write_text("kali ALL=(ALL) NOPASSWD: ALL\n", encoding="utf-8")
            attn_res = check_sudo_policy(sudoers_path=sudoers, dropin_dir=drop_dir)
            self.assertEqual(attn_res.status, Status.ATTENTION)
            self.assertEqual(attn_res.details["nopasswd_count"], 1)

    def test_failed_services_check_states(self) -> None:
        ok_res = check_failed_services(
            runner=lambda args, timeout=5: CommandResult(tuple(args), True, 0, stdout="")
        )
        self.assertEqual(ok_res.status, Status.OK)

        attn_res = check_failed_services(
            runner=lambda args, timeout=5: CommandResult(
                tuple(args),
                True,
                0,
                stdout="ufw.service loaded failed failed Uncomplicated firewall\n",
            )
        )
        self.assertEqual(attn_res.status, Status.ATTENTION)
        self.assertIn("ufw.service", attn_res.finding)

        na_res = check_failed_services(
            runner=lambda args, timeout=5: CommandResult(
                tuple(args),
                True,
                1,
                stderr="System has not been booted with systemd as init system (PID 1).",
            )
        )
        self.assertEqual(na_res.status, Status.NOT_APPLICABLE)

    def test_privileged_sshd_t_and_ss_tulnp_process(self) -> None:
        ss_out = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))\n'
        )
        port_res = check_listening_ports(
            runner=lambda args, timeout=5: CommandResult(tuple(args), True, 0, stdout=ss_out),
            privileged=True,
        )
        self.assertEqual(port_res.status, Status.OK)
        self.assertEqual(port_res.details["loopback_only"][0]["process"], "sshd")

        ssh_res = check_ssh_config(
            finder=lambda name: "/usr/sbin/sshd",
            runner=lambda args, timeout=5: CommandResult(
                tuple(args),
                True,
                0,
                stdout="permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\nx11forwarding no\n",
            ),
            privileged=True,
        )
        self.assertEqual(ssh_res.status, Status.OK)
        self.assertEqual(ssh_res.details["files_read"], ["sshd -T (effective configuration)"])


if __name__ == "__main__":
    unittest.main()
