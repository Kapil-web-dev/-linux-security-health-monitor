"""Interactive CLI shell for Linux Security Health Monitor.

Running ``linux-security-monitor`` or ``lshm`` with no arguments starts this
interactive session, inspired by modern CLI tools (supports slash commands like
``/check``, ``/report``, ``/baseline``, ``/compare``, ``/doctor``, ``/help``).
"""

from __future__ import annotations

import cmd
import os
import shlex
import sys
from pathlib import Path
from typing import TextIO

from . import TOOL_NAME, __version__
from .checks import run_all_checks
from .doctor import format_doctor_report
from .integrity import (
    BaselineExistsError,
    IntegrityError,
    build_baseline,
    compare_scan_to_baseline,
    format_baseline_result,
    format_comparison,
    load_baseline,
    scan_paths,
    write_baseline,
)
from .models import CheckResult, CheckSettings, Status
from .report import (
    ReportWriteError,
    build_report,
    render_report,
    write_all_reports,
    write_report,
)
from .system import (
    Distribution,
    authenticate_sudo,
    detect_distribution,
    make_sudo_runner,
)


def _use_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _style(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


class SecurityMonitorShell(cmd.Cmd):
    """Beginner-friendly interactive command loop."""

    ruler = "-"

    def __init__(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        distro: Distribution | None = None,
    ) -> None:
        super().__init__(stdin=stdin, stdout=stdout)
        self.use_rawinput = stdin is None
        self.distro = distro or detect_distribution()
        self.settings = CheckSettings()
        self.last_results: list[CheckResult] | None = None
        self.last_report: dict | None = None
        self._color = _use_color(self.stdout)
        self.prompt = _style("lshm> ", "1;36", self._color)
        self.intro = self._build_banner()

    def _out(self, text: str = "") -> None:
        self.stdout.write(text + "\n")
        self.stdout.flush()

    def _build_banner(self) -> str:
        title = _style(f"{TOOL_NAME} v{__version__}", "1;32", self._color)
        return "\n".join(
            [
                f"{title}  ({self.distro.pretty_name})",
                "Read-only informational checks (no sudo, no system modifications).",
                "Type /check to run checks, /help for commands, or /exit to quit.",
            ]
        )

    def precmd(self, line: str) -> str:
        stripped = line.strip()
        if stripped.startswith("/"):
            return stripped[1:]
        return stripped

    def emptyline(self) -> bool:
        return False

    def default(self, line: str) -> None:
        self._out(f"Unknown command: {line!r}. Type /help to see available commands.")

    def _run_checks_now(self, use_sudo: bool | None = None) -> tuple[list[CheckResult], dict] | None:
        want_sudo = self.settings.use_sudo if use_sudo is None else use_sudo
        runner = None
        settings = self.settings
        if want_sudo:
            ok, err = authenticate_sudo()
            if not ok:
                self._out(f"Error: {err}")
                return None
            runner = make_sudo_runner()
            settings = CheckSettings(
                min_free_percent=self.settings.min_free_percent,
                failed_login_hours=self.settings.failed_login_hours,
                failed_login_threshold=self.settings.failed_login_threshold,
                use_sudo=True,
            )
        results = run_all_checks(self.distro, settings, runner=runner)
        report = build_report(results, self.distro)
        self.last_results = results
        self.last_report = report
        return results, report

    def do_check(self, arg: str) -> None:
        """Run all read-only system checks: /check [--use-sudo]"""
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            self._out(f"Invalid arguments: {exc}")
            return
        if tokens not in ([], ["--use-sudo"]):
            self._out("Usage: /check [--use-sudo]")
            return
        outcome = self._run_checks_now(use_sudo=True if tokens == ["--use-sudo"] else None)
        if outcome is None:
            return
        _, report = outcome
        self._out(render_report(report, "text"))

    def do_status(self, arg: str) -> None:
        """Show a compact status table (runs checks if not yet run): /status"""
        if arg.strip():
            self._out("Usage: /status")
            return
        results = self.last_results
        if results is None:
            outcome = self._run_checks_now()
            if outcome is None:
                return
            results, _ = outcome
        for item in results:
            color = {
                Status.OK: "32",
                Status.ATTENTION: "33",
                Status.UNKNOWN: "36",
                Status.NOT_APPLICABLE: "90",
            }[item.status]
            badge = _style(f"[{item.status.value}]", color, self._color)
            self._out(f"{badge:<20} {item.name}: {item.finding}")

    def do_report(self, arg: str) -> None:
        """Save a report: /report <text|json|markdown|html> <output_path>"""
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            self._out(f"Invalid arguments: {exc}")
            return
        if len(tokens) != 2 or tokens[0] not in {"text", "json", "markdown", "html"}:
            self._out("Usage: /report <text|json|markdown|html> <output_path>")
            return

        fmt, destination = tokens
        report = self.last_report
        if report is None:
            outcome = self._run_checks_now()
            if outcome is None:
                return
            _, report = outcome
        rendered = render_report(report, fmt)
        try:
            saved = write_report(destination, rendered)
        except ReportWriteError as exc:
            self._out(f"Error: {exc}")
            return
        self._out(f"Report saved: {saved} ({fmt}, mode 0600)")

    def do_audit(self, arg: str) -> None:
        """Run full audit and export HTML, JSON, Markdown, and text reports: /audit [output_dir] [--use-sudo]"""
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            self._out(f"Invalid arguments: {exc}")
            return
        want_sudo: bool | None = None
        dirs: list[str] = []
        for token in tokens:
            if token == "--use-sudo":
                want_sudo = True
            else:
                dirs.append(token)
        if len(dirs) > 1:
            self._out("Usage: /audit [output_dir] [--use-sudo]")
            return
        out_dir = dirs[0] if dirs else "./audit-reports"
        outcome = self._run_checks_now(use_sudo=want_sudo)
        if outcome is None:
            return
        _, report = outcome
        try:
            saved = write_all_reports(report, out_dir)
        except ReportWriteError as exc:
            self._out(f"Error: {exc}")
            return
        self._out(f"Overall: {report['summary']['overall']} (Pass rate: {report['summary'].get('score_percent')}%)")
        self._out("Saved downloadable audit reports (mode 0600):")
        for fmt, path in saved.items():
            self._out(f"  - {fmt:<8} {path}")

    def do_baseline(self, arg: str) -> None:
        """Create an integrity baseline: /baseline <dir> <output.json> [--overwrite]"""
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            self._out(f"Invalid arguments: {exc}")
            return

        overwrite = False
        filtered: list[str] = []
        for token in tokens:
            if token == "--overwrite":
                overwrite = True
            else:
                filtered.append(token)

        if len(filtered) < 2:
            self._out(
                "Usage: /baseline <dir> [<dir2> ...] <output.json> [--overwrite]"
            )
            return

        dirs, output = filtered[:-1], filtered[-1]
        output_path = Path(os.path.abspath(os.path.expanduser(output)))
        try:
            scan = scan_paths(dirs, ignore_paths=[output_path])
            baseline = build_baseline(scan)
            saved = write_baseline(baseline, output_path, overwrite=overwrite)
        except BaselineExistsError as exc:
            self._out(f"Error: {exc}")
            return
        except IntegrityError as exc:
            self._out(f"Error: {exc}")
            return
        self._out(format_baseline_result(scan, saved))

    def do_compare(self, arg: str) -> None:
        """Compare directories to a baseline: /compare <dir> <baseline.json>"""
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            self._out(f"Invalid arguments: {exc}")
            return
        if len(tokens) < 2:
            self._out("Usage: /compare <dir> [<dir2> ...] <baseline.json>")
            return

        dirs, baseline_arg = tokens[:-1], tokens[-1]
        baseline_path = Path(os.path.abspath(os.path.expanduser(baseline_arg)))
        try:
            doc = load_baseline(baseline_path)
            scan = scan_paths(dirs, ignore_paths=[baseline_path])
            comparison = compare_scan_to_baseline(scan, doc)
        except IntegrityError as exc:
            self._out(f"Error: {exc}")
            return
        self._out(format_comparison(comparison))

    def do_config(self, arg: str) -> None:
        """View or update thresholds: /config [min-free <pct> | login-hours <hrs> | login-threshold <n>]"""
        try:
            tokens = shlex.split(arg)
        except ValueError as exc:
            self._out(f"Invalid arguments: {exc}")
            return

        if not tokens:
            self._out(
                "Current session thresholds:\n"
                f"  min-free:        {self.settings.min_free_percent:g}%\n"
                f"  login-hours:     {self.settings.failed_login_hours:g}h\n"
                f"  login-threshold: {self.settings.failed_login_threshold}\n"
                f"  use-sudo:        {'on' if self.settings.use_sudo else 'off'}"
            )
            return

        if len(tokens) != 2:
            self._out(
                "Usage: /config [min-free <0-100> | login-hours <hours> | login-threshold <int>=1 | use-sudo <on|off>]"
            )
            return

        key, raw_value = tokens
        try:
            if key == "min-free":
                val = float(raw_value)
                if not 0 <= val <= 100:
                    raise ValueError("min-free must be between 0 and 100")
                self.settings = CheckSettings(
                    min_free_percent=val,
                    failed_login_hours=self.settings.failed_login_hours,
                    failed_login_threshold=self.settings.failed_login_threshold,
                    use_sudo=self.settings.use_sudo,
                )
            elif key == "login-hours":
                val = float(raw_value)
                if val <= 0:
                    raise ValueError("login-hours must be > 0")
                self.settings = CheckSettings(
                    min_free_percent=self.settings.min_free_percent,
                    failed_login_hours=val,
                    failed_login_threshold=self.settings.failed_login_threshold,
                    use_sudo=self.settings.use_sudo,
                )
            elif key == "login-threshold":
                val_int = int(raw_value)
                if val_int < 1:
                    raise ValueError("login-threshold must be >= 1")
                self.settings = CheckSettings(
                    min_free_percent=self.settings.min_free_percent,
                    failed_login_hours=self.settings.failed_login_hours,
                    failed_login_threshold=val_int,
                    use_sudo=self.settings.use_sudo,
                )
            elif key == "use-sudo":
                norm = raw_value.lower()
                if norm not in {"on", "off", "true", "false"}:
                    raise ValueError("use-sudo must be 'on' or 'off'")
                self.settings = CheckSettings(
                    min_free_percent=self.settings.min_free_percent,
                    failed_login_hours=self.settings.failed_login_hours,
                    failed_login_threshold=self.settings.failed_login_threshold,
                    use_sudo=norm in {"on", "true"},
                )
            else:
                self._out(f"Unknown setting: {key}")
                return
        except ValueError as exc:
            self._out(f"Invalid value: {exc}")
            return

        self.last_results = None
        self.last_report = None
        self._out(f"Updated {key} to {raw_value}.")

    def do_doctor(self, arg: str) -> None:
        """Inspect available read-only tools and log permissions: /doctor"""
        if arg.strip():
            self._out("Usage: /doctor")
            return
        self._out(format_doctor_report(self.distro))

    def do_help(self, arg: str) -> None:
        """Show interactive commands: /help"""
        if arg.strip():
            super().do_help(arg.lstrip("/"))
            return
        self._out(
            "Available commands (leading '/' is optional):\n"
            "  /audit [dir] [--use-sudo]                Full audit + export HTML/JSON/MD/TXT\n"
            "  /check [--use-sudo]                      Run all read-only system checks\n"
            "  /status                                  Compact one-line status summary\n"
            "  /report <text|json|markdown|html> <file> Save single report (mode 0600)\n"
            "  /baseline <dir> <out.json> [--overwrite] Create SHA-256 baseline\n"
            "  /compare <dir> <baseline.json>           Compare directory against baseline\n"
            "  /config [key value]                      View or change check thresholds\n"
            "  /doctor                                  Check environment & tool visibility\n"
            "  /help                                    Show this help message\n"
            "  /exit                                    Quit the CLI"
        )

    def do_exit(self, arg: str) -> bool:
        """Exit the interactive CLI: /exit"""
        self._out("Goodbye.")
        return True

    def do_quit(self, arg: str) -> bool:
        """Exit the interactive CLI: /quit"""
        return self.do_exit(arg)

    def do_EOF(self, arg: str) -> bool:
        """Exit cleanly on Ctrl+D."""
        self._out("")
        return self.do_exit(arg)


def run_interactive(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    distro: Distribution | None = None,
) -> int:
    """Start the interactive CLI session and return an exit code."""
    shell = SecurityMonitorShell(stdin=stdin, stdout=stdout, distro=distro)
    try:
        shell.cmdloop()
    except KeyboardInterrupt:
        (stdout or sys.stdout).write("\nInterrupted. No changes were made.\n")
        return 130
    return 0
