"""Failed-login summaries with a privacy-preserving design.

We read a bounded tail of common authentication logs, or a bounded journal
query when no log file is readable. Only aggregate counts leave this module;
raw lines, usernames, addresses, and hostnames are never stored in the result.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Iterable

from ..models import CheckResult, CheckSettings, Status
from ..system import CommandResult, run_command

AUTH_LOG_PATHS = (Path("/var/log/auth.log"), Path("/var/log/secure"))
MAX_TAIL_BYTES = 2_000_000
JOURNAL_LIMIT = 5_000

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_SYSLOG_TIMESTAMP = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})"
)
_ISO_TIMESTAMP = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

_FAILURE_KINDS = (
    ("password", re.compile(r"Failed password\b", re.IGNORECASE)),
    ("publickey", re.compile(r"Failed publickey\b", re.IGNORECASE)),
    (
        "keyboard-interactive",
        re.compile(r"Failed keyboard-interactive\b", re.IGNORECASE),
    ),
    ("pam", re.compile(r"authentication failure;", re.IGNORECASE)),
    (
        "other",
        re.compile(r"\bFailed (?:gssapi|hostbased|none)\b", re.IGNORECASE),
    ),
)


@dataclass
class LogAnalysis:
    """Aggregate counts only. This is intentionally not a list of log lines."""

    failed_total: int = 0
    recent: int = 0
    undated: int = 0
    older: int = 0
    future: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)

    def add(self, other: "LogAnalysis") -> None:
        self.failed_total += other.failed_total
        self.recent += other.recent
        self.undated += other.undated
        self.older += other.older
        self.future += other.future
        for kind, count in other.by_kind.items():
            self.by_kind[kind] = self.by_kind.get(kind, 0) + count


@dataclass(frozen=True)
class TailResult:
    text: str | None
    truncated: bool
    error: str | None = None


@dataclass(frozen=True)
class LogSource:
    label: str
    path: Path | None
    analysis: LogAnalysis
    truncated: bool


def _failure_kind(line: str) -> str | None:
    for kind, pattern in _FAILURE_KINDS:
        if pattern.search(line):
            return kind
    return None


def _ensure_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return value


def parse_log_timestamp(line: str, now: datetime) -> datetime | None:
    """Parse the two common authentication-log timestamp styles.

    Syslog timestamps omit the year, so the current year is assumed and the
    year is moved back if that would place the entry slightly in the future.
    Local timestamps use the machine's current UTC offset; an entry made during
    a daylight-saving transition can therefore be off by an hour.
    """
    now = _ensure_aware(now)

    iso_match = _ISO_TIMESTAMP.match(line)
    if iso_match:
        stamp = iso_match.group("stamp").replace(",", ".")
        if stamp.endswith("Z"):
            stamp = stamp[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(stamp)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=now.tzinfo)
        return parsed.astimezone(now.tzinfo)

    syslog_match = _SYSLOG_TIMESTAMP.match(line)
    if not syslog_match:
        return None
    month = _MONTHS.get(syslog_match.group("month"))
    if month is None:
        return None
    try:
        hour, minute, second = (
            int(part) for part in syslog_match.group("time").split(":")
        )
        parsed = datetime(
            now.year,
            month,
            int(syslog_match.group("day")),
            hour,
            minute,
            second,
            tzinfo=now.tzinfo,
        )
    except ValueError:
        return None

    # A December log read in January would otherwise be almost a year in the
    # future. Move it to the previous year in that case.
    if parsed > now + timedelta(days=2):
        try:
            parsed = parsed.replace(year=parsed.year - 1)
        except ValueError:
            return None
    return parsed


def analyze_log_text(
    text: str, now: datetime, window_hours: float
) -> LogAnalysis:
    """Count failed-login entries without retaining any raw log content."""
    now = _ensure_aware(now)
    window_start = now - timedelta(hours=window_hours)
    future_limit = now + timedelta(minutes=5)
    analysis = LogAnalysis()

    for line in text.splitlines():
        kind = _failure_kind(line)
        if kind is None:
            continue
        analysis.failed_total += 1
        analysis.by_kind[kind] = analysis.by_kind.get(kind, 0) + 1
        timestamp = parse_log_timestamp(line, now)
        if timestamp is None:
            analysis.undated += 1
        elif timestamp > future_limit:
            analysis.future += 1
        elif timestamp < window_start:
            analysis.older += 1
        else:
            analysis.recent += 1
    return analysis


def tail_text(path: Path, max_bytes: int = MAX_TAIL_BYTES) -> TailResult:
    """Read only the last ``max_bytes`` of a log file.

    If the file is larger than the cap, the first partial line is discarded so
    the parser does not count half an entry.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return TailResult(text=None, truncated=False, error="File not found")
    except PermissionError:
        return TailResult(text=None, truncated=False, error="Permission denied")
    except OSError as exc:
        return TailResult(text=None, truncated=False, error=exc.strerror or str(exc))

    start = max(0, size - max_bytes)
    try:
        with path.open("rb") as handle:
            handle.seek(start)
            raw = handle.read(max_bytes)
    except PermissionError:
        return TailResult(text=None, truncated=False, error="Permission denied")
    except OSError as exc:
        return TailResult(text=None, truncated=False, error=exc.strerror or str(exc))

    text = raw.decode("utf-8", errors="replace")
    truncated = start > 0
    if truncated:
        newline = text.find("\n")
        if newline == -1:
            return TailResult(text="", truncated=True)
        text = text[newline + 1 :]
    return TailResult(text=text, truncated=truncated)


def _source_summary(source: LogSource) -> dict[str, object]:
    return {
        "source": source.label,
        "recent_failures": source.analysis.recent,
        "undated_failures": source.analysis.undated,
        "older_failures_in_tail": source.analysis.older,
        "truncated_tail": source.truncated,
    }


def check_failed_logins(
    settings: CheckSettings,
    runner: Callable[..., CommandResult] | None = None,
    now: datetime | None = None,
    log_paths: Iterable[Path] = AUTH_LOG_PATHS,
    max_bytes: int = MAX_TAIL_BYTES,
    journal_limit: int = JOURNAL_LIMIT,
) -> CheckResult:
    """Count failed logins over the configured recent window.

    Raw log lines are discarded while parsing. The result contains only
    aggregate counts and the names of the sources, never usernames or IPs.
    """
    runner = runner or run_command
    now = _ensure_aware(now or datetime.now().astimezone())
    hours = settings.failed_login_hours
    threshold = settings.failed_login_threshold

    sources: list[LogSource] = []
    missing: list[str] = []
    errors: list[str] = []
    limitations: list[str] = [
        "Only common authentication log locations are checked: "
        "/var/log/auth.log and /var/log/secure. Rotated logs are not read.",
        f"At most {max_bytes:,} bytes are read from the end of each log file. "
        "Failures earlier in a very large file may be missed.",
        "Log formats differ between distributions. Lines without a parseable "
        "timestamp are counted separately and clearly labelled.",
        "Syslog timestamps omit the year, and daylight-saving transitions can "
        "shift local timestamps by an hour.",
        "The report never includes raw log lines, usernames, IP addresses, or "
        "hostnames. Only aggregate counts are retained.",
    ]

    for path in log_paths:
        if not path.exists():
            missing.append(str(path))
            continue
        tail = tail_text(path, max_bytes=max_bytes)
        if tail.text is None and settings.use_sudo and str(path) in {"/var/log/auth.log", "/var/log/secure"}:
            sudo_tail = runner(["tail", "-c", str(max_bytes), str(path)], timeout=10)
            if sudo_tail.found and sudo_tail.error is None and sudo_tail.returncode == 0:
                text = sudo_tail.stdout
                truncated = len(text.encode("utf-8", errors="replace")) >= max_bytes
                if truncated:
                    newline = text.find("\n")
                    text = "" if newline == -1 else text[newline + 1 :]
                tail = TailResult(text=text, truncated=truncated)
        if tail.text is None:
            errors.append(f"{path}: {tail.error or 'unreadable'}")
            continue
        analysis = analyze_log_text(tail.text, now, hours)
        sources.append(
            LogSource(
                label=str(path),
                path=path,
                analysis=analysis,
                truncated=tail.truncated,
            )
        )

    used_journal = False
    if not sources:
        journal_result = runner(
            [
                "journalctl",
                "SYSLOG_FACILITY=4",
                "SYSLOG_FACILITY=10",
                "--since",
                f"{int(hours * 3600)} seconds ago",
                "-n",
                str(journal_limit),
                "-r",
                "--no-pager",
                "-o",
                "short-iso",
            ],
            timeout=10,
        )
        lowered_journal = (journal_result.output or "").lower()
        if not journal_result.found:
            limitations.append("journalctl was not available as a fallback.")
        elif journal_result.error:
            errors.append(f"systemd journal: {journal_result.error}")
        elif journal_result.returncode != 0:
            detail = " ".join((journal_result.output or "").split())[:160]
            errors.append(
                "systemd journal could not be read"
                + (f": {detail}" if detail else " (permission denied or unavailable)")
            )
        elif (
            "not seeing messages from other users and the system" in lowered_journal
            or "insufficient permissions" in lowered_journal
        ):
            errors.append(
                "systemd journal does not include system authentication messages "
                "for this user (insufficient permissions)"
            )
        else:
            analysis = analyze_log_text(journal_result.stdout, now, hours)
            sources.append(
                LogSource(
                    label="systemd journal (bounded auth query)",
                    path=None,
                    analysis=analysis,
                    truncated=True,
                )
            )
            used_journal = True
            limitations.append(
                f"The journal query was filtered to auth facilities, capped at "
                f"{journal_limit:,} recent entries, and requires permission to "
                "read the system journal."
            )

    if missing:
        limitations.append("Log files not present: " + ", ".join(sorted(missing)))
    if errors:
        limitations.extend(f"Could not read {item}." for item in errors)

    if not sources:
        return CheckResult(
            name="Failed logins",
            status=Status.UNKNOWN,
            finding="Authentication logs could not be read.",
            explanation=(
                "The check found no readable auth.log or secure file, and the "
                "system journal was unavailable or not readable. Report this as "
                "an access limitation, not as proof that there were no failures."
            ),
            limitations=limitations,
            details={
                "window_hours": hours,
                "threshold": threshold,
                "missing_log_files": sorted(missing),
                "source_errors": errors,
            },
        )

    totals = LogAnalysis()
    for source in sources:
        totals.add(source.analysis)

    if totals.recent >= threshold:
        status = Status.ATTENTION
        finding = (
            f"{totals.recent} failed-login entr"
            f"{'y' if totals.recent == 1 else 'ies'} in the last "
            f"{hours:g} hours (threshold: {threshold})."
        )
        explanation = (
            "The number of failed logins is at or above the configured "
            "threshold. Failed logins can be caused by a mistyped password, an "
            "old saved credential, or automated guessing. Review authentication "
            "activity through your normal administrative process; this report "
            "contains no usernames or addresses."
        )
    elif totals.undated or totals.future:
        status = Status.UNKNOWN
        finding = (
            f"{totals.recent} failed-login entr"
            f"{'y' if totals.recent == 1 else 'ies'} in the last "
            f"{hours:g} hours; {totals.undated} failed entr"
            f"{'y' if totals.undated == 1 else 'ies'} could not be timestamped."
        )
        explanation = (
            "Some failed-login lines could not be placed in the recent time "
            "window, so the count is not complete enough to judge against the "
            "threshold. The count for all readable data is shown in the JSON "
            "details. This is a reporting limitation, not automatically an "
            "attack."
        )
        if totals.future:
            explanation += (
                " Some entries had timestamps in the future, often because of "
                "clock or log-format differences."
            )
    else:
        status = Status.OK
        if totals.recent == 0:
            finding = (
                f"No failed-login entries were found in the last {hours:g} hours."
            )
        else:
            finding = (
                f"{totals.recent} failed-login entr"
                f"{'y' if totals.recent == 1 else 'ies'} in the last "
                f"{hours:g} hours, below the threshold of {threshold}."
            )
        explanation = (
            "The aggregate count is below the configured threshold. A small "
            "number of failed logins is often normal, and this check does not "
            "identify who attempted them."
        )

    if used_journal and totals.undated:
        limitations.append(
            "The bounded journal query can contain lines from many services; "
            "only recognised authentication-failure patterns are counted."
        )

    details = {
        "window_hours": hours,
        "threshold": threshold,
        "recent_failures": totals.recent,
        "unparsed_failures": totals.undated,
        "future_timestamp_failures": totals.future,
        "older_failures_in_tail": totals.older,
        "total_failures_in_read_data": totals.failed_total,
        "counts_by_pattern": totals.by_kind,
        "sources": [_source_summary(source) for source in sources],
        "missing_log_files": sorted(missing),
        "source_errors": errors,
    }

    return CheckResult(
        name="Failed logins",
        status=status,
        finding=finding,
        explanation=explanation,
        limitations=limitations,
        details=details,
    )
