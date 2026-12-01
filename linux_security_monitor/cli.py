"""Command-line interface for Linux Security Health Monitor."""

from __future__ import annotations

import argparse
import math
import os
import stat
import sys
from pathlib import Path

from . import TOOL_NAME, __version__
from .anonymize import anonymize_report, build_demo_report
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
from .interactive import run_interactive
from .models import CheckResult, CheckSettings, Status
from .report import (
    ReportWriteError,
    build_report,
    render_report,
    write_all_reports,
    write_report,
)
from .server import (
    ServerConfig,
    ServerError,
    create_http_server,
    default_server_data_dir,
    upload_report_to_server,
    validate_report_payload,
)
from .system import authenticate_sudo, detect_distribution, make_sudo_runner

EXIT_OK = 0
EXIT_ATTENTION = 1
EXIT_ERROR = 2

EXAMPLES = """\
examples:
  lshm                                         (interactive CLI session)
  lshm audit --output-dir ./audit-reports      (run full audit & save HTML/JSON/MD/TXT)
  lshm audit --use-sudo --output-dir ./reports (prompt via sudo once for full read-only audit)
  lshm check
  lshm check --use-sudo
  lshm check --format json --output report.json
  lshm check --format html --output report.html
  lshm integrity baseline --path ~/Documents --output baseline.json
  lshm integrity compare --path ~/Documents --baseline baseline.json
  lshm doctor

  (Or invoke via: python3 -m linux_security_monitor <command>)

All checks are read-only. By default, the program never uses sudo. If you
explicitly pass --use-sudo, the system 'sudo' tool prompts on your terminal
once (Python never reads your password) and runs only allowlisted read-only
inspection commands.
"""


def _percentage(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number between 0 and 100") from exc
    if not math.isfinite(number) or not 0 <= number <= 100:
        raise argparse.ArgumentTypeError("must be a number between 0 and 100")
    return number


def _positive_hours(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive number of hours") from exc
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number of hours")
    return number


def _positive_threshold(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer of 1 or more") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be an integer of 1 or more")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser, kept separate so tests can inspect it."""
    parser = argparse.ArgumentParser(
        prog="python3 -m linux_security_monitor",
        description=(
            "Read-only, beginner-friendly Linux security health checks with "
            "plain-language explanations."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=False)

    subparsers.add_parser(
        "interactive",
        help="start the interactive CLI session (default when run with no arguments)",
        description=(
            "Launch an interactive read-only CLI shell with /check, /report, "
            "/baseline, /compare, and /doctor commands."
        ),
    )

    subparsers.add_parser(
        "doctor",
        help="show available read-only tools, Python version, and log access",
        description=(
            "Inspect the local environment to show which firewall, package, "
            "service, and log sources are visible to the current user."
        ),
    )

    check = subparsers.add_parser(
        "check",
        help="run available system checks and print a summary",
        description=(
            "Run the available informational checks. This does not modify the "
            "system and does not require sudo."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    check.add_argument(
        "--format",
        choices=("text", "json", "markdown", "html"),
        default="text",
        help="report format (default: text)",
    )
    check.add_argument(
        "--output",
        metavar="PATH",
        help=(
            "save the report to PATH. The parent directory must exist. Existing "
            "regular files at this exact path are replaced."
        ),
    )
    check.add_argument(
        "--min-free-percent",
        type=_percentage,
        default=15.0,
        metavar="PERCENT",
        help="flag filesystems below this percentage free (default: 15)",
    )
    check.add_argument(
        "--failed-login-hours",
        type=_positive_hours,
        default=24.0,
        metavar="HOURS",
        help="recent failed-login window (default: 24)",
    )
    check.add_argument(
        "--failed-login-threshold",
        type=_positive_threshold,
        default=10,
        metavar="COUNT",
        help="flag this many or more recent failed logins (default: 10)",
    )
    check.add_argument(
        "--use-sudo",
        action="store_true",
        help="prompt via OS 'sudo' once to run allowlisted read-only audit commands with elevated visibility",
    )
    check.add_argument(
        "--demo",
        action="store_true",
        help="use fictional demo data instead of reading local host data",
    )
    check.add_argument(
        "--anonymize",
        action="store_true",
        help="mask local usernames and home paths in the generated report",
    )

    audit = subparsers.add_parser(
        "audit",
        help="run full read-only audit and save downloadable HTML, JSON, Markdown, and text reports",
        description=(
            "Run all available read-only security audit checks, compute an "
            "informational pass rate, and export HTML, JSON, Markdown, and text "
            "reports into a single directory."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    audit.add_argument(
        "--output-dir",
        default="./audit-reports",
        metavar="DIR",
        help="directory where all report formats are saved (default: ./audit-reports)",
    )
    audit.add_argument(
        "--prefix",
        default="audit_report",
        metavar="NAME",
        help="filename prefix for saved reports (default: audit_report)",
    )
    audit.add_argument(
        "--min-free-percent",
        type=_percentage,
        default=15.0,
        metavar="PERCENT",
        help="flag filesystems below this percentage free (default: 15)",
    )
    audit.add_argument(
        "--failed-login-hours",
        type=_positive_hours,
        default=24.0,
        metavar="HOURS",
        help="recent failed-login window (default: 24)",
    )
    audit.add_argument(
        "--failed-login-threshold",
        type=_positive_threshold,
        default=10,
        metavar="COUNT",
        help="flag this many or more recent failed logins (default: 10)",
    )
    audit.add_argument(
        "--integrity-path",
        action="append",
        metavar="DIR",
        help="optional directory to include in file-integrity comparison",
    )
    audit.add_argument(
        "--integrity-baseline",
        metavar="FILE",
        help="optional baseline JSON file to compare against --integrity-path",
    )
    audit.add_argument(
        "--use-sudo",
        action="store_true",
        help="prompt via OS 'sudo' once to run allowlisted read-only audit commands with elevated visibility",
    )
    audit.add_argument(
        "--demo",
        action="store_true",
        help="generate fictional demo reports without reading local host data",
    )
    audit.add_argument(
        "--anonymize",
        action="store_true",
        help="mask local usernames and home paths before saving or uploading",
    )
    audit.add_argument(
        "--upload",
        metavar="URL",
        help="upload the generated JSON audit report to an lshm server URL",
    )
    audit.add_argument(
        "--token",
        metavar="TOKEN",
        help="Bearer token for --upload (or set LSHM_SERVER_TOKEN)",
    )

    serve = subparsers.add_parser(
        "serve",
        help="start the web dashboard and collector server (tunnel-ready)",
        description=(
            "Start a local Python web dashboard and collector API. Supports "
            "--demo (fictional data only), anonymized local scans, multi-format "
            "downloads, and Bearer token auth for SSH/Cloudflare tunnels."
        ),
    )
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind address (default: 127.0.0.1; non-loopback enforces Bearer token auth)",
    )
    serve.add_argument(
        "--port",
        type=int,
        default=8787,
        help="TCP port to listen on (default: 8787)",
    )
    serve.add_argument(
        "--data-dir",
        metavar="DIR",
        help="directory for stored JSON reports (default: outside repository in user data dir)",
    )
    serve.add_argument(
        "--demo",
        action="store_true",
        help="serve fictional demo reports only and never read local host data",
    )
    serve.add_argument(
        "--no-anonymize",
        action="store_true",
        help="keep raw usernames/paths on server-triggered local audits (default masks them)",
    )
    serve.add_argument(
        "--token",
        metavar="TOKEN",
        help="Bearer token required by API/UI requests (or set LSHM_SERVER_TOKEN)",
    )

    push = subparsers.add_parser(
        "push",
        help="upload a saved JSON report to a remote lshm server",
        description="Push an existing audit JSON report to a running lshm serve instance.",
    )
    push.add_argument("report_file", metavar="FILE", help="path to JSON report file")
    push.add_argument("--server", required=True, metavar="URL", help="server base URL")
    push.add_argument("--token", metavar="TOKEN", help="Bearer token (or LSHM_SERVER_TOKEN)")
    push.add_argument(
        "--anonymize",
        action="store_true",
        help="mask local usernames and home paths before uploading",
    )

    integrity = subparsers.add_parser(
        "integrity",
        help="create or compare an explicit SHA-256 file baseline",
        description=(
            "File-integrity commands. A baseline is only written when you run "
            "the baseline command and name the output file."
        ),
    )
    integrity_sub = integrity.add_subparsers(
        dest="integrity_command", required=True
    )

    baseline = integrity_sub.add_parser(
        "baseline",
        help="create a new SHA-256 baseline for selected directories",
        description=(
            "Hash regular files under the selected directories and write a "
            "baseline. Existing baselines are protected unless --overwrite is "
            "given explicitly. Symbolic links are not followed."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    baseline.add_argument(
        "--path",
        action="append",
        required=True,
        metavar="DIR",
        help="directory to baseline; repeat for more than one directory",
    )
    baseline.add_argument(
        "--output",
        required=True,
        metavar="FILE",
        help="destination baseline JSON file (mode 600)",
    )
    baseline.add_argument(
        "--overwrite",
        action="store_true",
        help="explicitly replace an existing baseline file",
    )

    compare = integrity_sub.add_parser(
        "compare",
        help="compare selected directories with an existing baseline",
        description=(
            "Hash the selected directories again and report added, removed, and "
            "changed files. The same --path values must be used as for the "
            "baseline."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    compare.add_argument(
        "--path",
        action="append",
        required=True,
        metavar="DIR",
        help="directory to compare; repeat for more than one directory",
    )
    compare.add_argument(
        "--baseline",
        required=True,
        metavar="FILE",
        help="baseline JSON file created by the baseline command",
    )

    return parser


def _summary_line(report: dict) -> str:
    counts = report.get("summary", {}).get("counts", {})
    return " | ".join(
        f"{status.value} {counts.get(status.value, 0)}" for status in Status
    )


def _run_check(args: argparse.Namespace) -> int:
    if args.demo:
        report = build_demo_report()
        rendered = render_report(report, args.format)
        if args.output:
            try:
                saved_path = write_report(args.output, rendered)
            except ReportWriteError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return EXIT_ERROR
            print(f"Report saved: {saved_path} ({args.format}, demo)")
        else:
            print(rendered, end="" if rendered.endswith("\n") else "\n")
        return EXIT_ATTENTION if report["summary"]["overall"] == Status.ATTENTION.value else EXIT_OK

    runner = None
    if args.use_sudo:
        ok, err = authenticate_sudo()
        if not ok:
            print(f"Error: {err}", file=sys.stderr)
            return EXIT_ERROR
        runner = make_sudo_runner()

    distro = detect_distribution()
    settings = CheckSettings(
        min_free_percent=args.min_free_percent,
        failed_login_hours=args.failed_login_hours,
        failed_login_threshold=args.failed_login_threshold,
        use_sudo=bool(args.use_sudo),
    )
    results = run_all_checks(distro, settings, runner=runner)
    report = build_report(results, distro)
    if args.anonymize:
        report = anonymize_report(report)
    rendered = render_report(report, args.format)
    overall = report["summary"]["overall"]

    if args.output:
        try:
            saved_path = write_report(args.output, rendered)
        except ReportWriteError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Report saved: {saved_path} ({args.format})")
        print(f"Overall: {overall}")
        print(f"Summary: {_summary_line(report)}")
        if overall == Status.UNKNOWN.value:
            print(
                "Some checks could not be completed. See the report's Unknown "
                "entries and limitations."
            )
        print("Informational checks only, not a complete security audit.")
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")

    return (
        EXIT_ATTENTION
        if any(result.status is Status.ATTENTION for result in results)
        else EXIT_OK
    )


def _inside(path: Path, root: Path) -> bool:
    try:
        return os.path.commonpath([str(path), str(root)]) == str(root)
    except ValueError:
        return False


def _run_integrity_baseline(args: argparse.Namespace) -> int:
    output_path = Path(os.path.abspath(os.path.expanduser(args.output)))
    try:
        scan = scan_paths(args.path, ignore_paths=[output_path])
        baseline = build_baseline(scan)
        saved_path = write_baseline(baseline, output_path, overwrite=args.overwrite)
    except BaselineExistsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        print(
            "No baseline was changed. Re-run with --overwrite only if you "
            "intend to replace it.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    except IntegrityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    print(format_baseline_result(scan, saved_path))
    for selected in args.path:
        selected_path = Path(os.path.abspath(os.path.expanduser(selected)))
        if _inside(output_path, selected_path):
            print(
                "\nNote: the baseline file is inside a monitored directory. It "
                "was excluded from this scan so it will not be reported as an "
                "added file. Protect it separately."
            )
            break
    return EXIT_OK


def _run_integrity_compare(args: argparse.Namespace) -> int:
    baseline_path = Path(os.path.abspath(os.path.expanduser(args.baseline)))
    try:
        document = load_baseline(baseline_path)
        scan = scan_paths(args.path, ignore_paths=[baseline_path])
        comparison = compare_scan_to_baseline(scan, document)
    except IntegrityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    print(format_comparison(comparison))

    try:
        mode = stat.S_IMODE(os.stat(baseline_path).st_mode)
        if mode & 0o077:
            print(
                f"\nWarning: baseline permissions are {mode:04o}, so group or "
                "other users may be able to read or change it. Protect the "
                "baseline; a hash baseline is only trustworthy if its own file "
                "is protected."
            )
    except OSError:
        pass

    if comparison.difference_count or comparison.has_comparison_gaps:
        return EXIT_ATTENTION
    return EXIT_OK


def _integrity_check_result(
    paths: list[str], baseline_file: str
) -> CheckResult:
    baseline_path = Path(os.path.abspath(os.path.expanduser(baseline_file)))
    try:
        document = load_baseline(baseline_path)
        scan = scan_paths(paths, ignore_paths=[baseline_path])
        comparison = compare_scan_to_baseline(scan, document)
    except IntegrityError as exc:
        return CheckResult(
            name="File integrity",
            status=Status.UNKNOWN,
            finding="File-integrity comparison could not be completed.",
            explanation="The selected baseline or directories could not be compared safely.",
            limitations=[str(exc)],
        )

    if comparison.difference_count:
        return CheckResult(
            name="File integrity",
            status=Status.ATTENTION,
            finding=(
                f"Changes detected against baseline: {comparison.added_count} added, "
                f"{comparison.removed_count} removed, {comparison.changed_count} changed."
            ),
            explanation=(
                "Files under the monitored directories differ from the saved SHA-256 "
                "baseline. Confirm whether these changes were expected."
            ),
            recommendations=["Run 'lshm integrity compare' to inspect the exact file list."],
            details={
                "added": comparison.added_count,
                "removed": comparison.removed_count,
                "changed": comparison.changed_count,
            },
        )

    if comparison.has_comparison_gaps:
        return CheckResult(
            name="File integrity",
            status=Status.UNKNOWN,
            finding="No content changes detected, but some entries were skipped.",
            explanation="Symbolic links or unreadable files could not be verified.",
            limitations=["Run 'lshm integrity compare' to review skipped entries."],
        )

    return CheckResult(
        name="File integrity",
        status=Status.OK,
        finding="All compared files match the saved SHA-256 baseline.",
        explanation=(
            "No added, removed, or modified regular files were detected under the "
            "monitored directories."
        ),
    )


def _run_audit(args: argparse.Namespace) -> int:
    if bool(args.integrity_path) != bool(args.integrity_baseline):
        print(
            "Error: --integrity-path and --integrity-baseline must be provided together.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    prefix = Path(args.prefix).name
    if not prefix or prefix in {".", ".."} or prefix != args.prefix:
        print("Error: --prefix must be a simple filename prefix without directory separators.", file=sys.stderr)
        return EXIT_ERROR

    if args.demo:
        report = build_demo_report()
    else:
        runner = None
        if args.use_sudo:
            ok, err = authenticate_sudo()
            if not ok:
                print(f"Error: {err}", file=sys.stderr)
                return EXIT_ERROR
            runner = make_sudo_runner()

        distro = detect_distribution()
        settings = CheckSettings(
            min_free_percent=args.min_free_percent,
            failed_login_hours=args.failed_login_hours,
            failed_login_threshold=args.failed_login_threshold,
            use_sudo=bool(args.use_sudo),
        )
        results = run_all_checks(distro, settings, runner=runner)
        if args.integrity_path and args.integrity_baseline:
            results.append(_integrity_check_result(args.integrity_path, args.integrity_baseline))

        report = build_report(results, distro, report_type="full-security-audit")
        if args.anonymize:
            report = anonymize_report(report)

    try:
        saved = write_all_reports(report, args.output_dir, prefix=prefix)
    except ReportWriteError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    summary = report["summary"]
    score = summary.get("score_percent")
    score_str = f"{score:.1f}%" if isinstance(score, (int, float)) else "N/A"
    print(f"Audit complete — Overall: {summary['overall']} | Evaluated pass rate: {score_str}")
    print(f"Summary: {_summary_line(report)}")
    print("Generated downloadable reports (mode 0600):")
    for fmt, path in saved.items():
        print(f"  - {fmt:<8} {path}")

    if args.upload:
        try:
            resp = upload_report_to_server(report, args.upload, token=args.token)
            print(f"Uploaded to server: report ID = {resp.get('id')}")
        except ServerError as exc:
            print(f"Error uploading report: {exc}", file=sys.stderr)
            return EXIT_ERROR

    print("Read-only local security audit summary (not a penetration test or certification).")

    return (
        EXIT_ATTENTION
        if summary.get("overall") == Status.ATTENTION.value
        else EXIT_OK
    )


def _run_serve(args: argparse.Namespace) -> int:
    data_dir = Path(os.path.abspath(os.path.expanduser(args.data_dir))) if args.data_dir else default_server_data_dir()
    config = ServerConfig(
        host=args.host,
        port=args.port,
        data_dir=data_dir,
        demo_mode=bool(args.demo),
        anonymize_local=not bool(args.no_anonymize),
        token=args.token,
    )
    try:
        httpd, token = create_http_server(config)
    except (OSError, ServerError) as exc:
        print(f"Error starting server: {exc}", file=sys.stderr)
        return EXIT_ERROR

    actual_host, actual_port = httpd.server_address[:2]
    url_host = "127.0.0.1" if actual_host == "0.0.0.0" else actual_host
    print(f"{TOOL_NAME} Server v{__version__}")
    print(f"URL:       http://{actual_host}:{actual_port}")
    print(f"Mode:      {'DEMO (fictional data only)' if config.demo_mode else 'COLLECTOR & AUDIT'}")
    print(f"Data dir:  {data_dir}")
    if token:
        print(f"Token:     {token}")
    else:
        print("Token:     none (localhost only)")
    print("")
    print("Optional tunnel examples (run in another terminal):")
    print(f"  SSH reverse tunnel:  ssh -R 8787:127.0.0.1:{actual_port} user@your-server")
    print(f"  Cloudflare tunnel:   cloudflared tunnel --url http://127.0.0.1:{actual_port}")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        httpd.server_close()
    return EXIT_OK


def _run_push(args: argparse.Namespace) -> int:
    import json

    report_path = Path(os.path.abspath(os.path.expanduser(args.report_file)))
    try:
        raw = report_path.read_text(encoding="utf-8", errors="replace")
        payload = validate_report_payload(json.loads(raw))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error reading report file: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.anonymize:
        payload = anonymize_report(payload)

    try:
        resp = upload_report_to_server(payload, args.server, token=args.token)
    except ServerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    print(f"Uploaded report successfully. Server report ID: {resp.get('id')}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Program entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command is None or args.command == "interactive":
            return run_interactive()
        if args.command == "doctor":
            print(format_doctor_report())
            return EXIT_OK
        if args.command == "audit":
            return _run_audit(args)
        if args.command == "serve":
            return _run_serve(args)
        if args.command == "push":
            return _run_push(args)
        if args.command == "check":
            return _run_check(args)
        if args.command == "integrity":
            if args.integrity_command == "baseline":
                return _run_integrity_baseline(args)
            if args.integrity_command == "compare":
                return _run_integrity_compare(args)
    except KeyboardInterrupt:
        print("\nInterrupted. No changes were made.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return EXIT_OK
    except Exception as exc:  # unexpected bug boundary; no traceback for beginners
        print(
            f"Unexpected error: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        print(
            "No system settings were changed. Re-run with --help to check the "
            "command syntax.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    parser.print_help()
    return EXIT_ERROR
