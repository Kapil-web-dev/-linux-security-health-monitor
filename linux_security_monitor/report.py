"""Report construction and rendering in text, JSON, Markdown, and HTML.

HTML values are escaped with :func:`html.escape`. Reports never contain raw log
lines, password hashes, or private keys, and all formats are built from the
same structured report dictionary.
"""

from __future__ import annotations

import html
import json
import os
import tempfile
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any

from . import TOOL_NAME, __version__
from .models import CheckResult, Status
from .system import Distribution

DISCLAIMER = (
    "This report summarizes local, read-only security audit checks; it is not "
    "a penetration test or formal compliance certification. The program never "
    "changes settings, starts or stops services, installs packages, or uses sudo. "
    "A result marked Unknown means the check could not be completed with current "
    "permissions or tools, not that the system is safe or unsafe."
)


class ReportWriteError(Exception):
    """A report file could not be written safely."""


def _local_datetime(value: datetime | None = None) -> datetime:
    current = value or datetime.now().astimezone()
    if current.tzinfo is None:
        return current.astimezone()
    return current.astimezone()


def format_local_datetime(value: datetime) -> str:
    """Format a local timestamp with numeric offset and zone name if available."""
    zone = value.strftime("%Z") or ""
    offset = value.strftime("%z")
    suffix = f"{offset} ({zone})" if zone else offset
    return f"{value:%Y-%m-%d %H:%M:%S} {suffix}".strip()


def _overall_status(results: list[CheckResult]) -> Status:
    if not results:
        return Status.UNKNOWN
    if any(result.status is Status.ATTENTION for result in results):
        return Status.ATTENTION
    if any(result.status is Status.UNKNOWN for result in results):
        return Status.UNKNOWN
    return Status.OK


def _compute_scores(counts: dict[str, int], total: int) -> dict[str, Any]:
    applicable = total - counts.get(Status.NOT_APPLICABLE.value, 0)
    evaluated = counts.get(Status.OK.value, 0) + counts.get(Status.ATTENTION.value, 0)
    score_percent = round((counts.get(Status.OK.value, 0) / evaluated) * 100, 1) if evaluated else None
    coverage_percent = round((evaluated / applicable) * 100, 1) if applicable else None
    return {
        "applicable_checks": applicable,
        "evaluated_checks": evaluated,
        "score_percent": score_percent,
        "coverage_percent": coverage_percent,
    }


def build_report(
    results: list[CheckResult],
    distro: Distribution,
    generated_at: datetime | None = None,
    report_type: str = "security-audit",
) -> dict[str, Any]:
    """Create a JSON-safe report from check results."""
    generated = _local_datetime(generated_at)
    counts = {status.value: 0 for status in Status}
    recommendations: list[dict[str, str]] = []
    for result in results:
        counts[result.status.value] += 1
        for rec in result.recommendations:
            recommendations.append({"check": result.name, "action": rec})

    notes = [DISCLAIMER]
    if distro.error:
        notes.append(
            "Distribution detection had a limitation: " + distro.error
        )

    score_info = _compute_scores(counts, len(results))

    return {
        "tool": {
            "name": TOOL_NAME,
            "version": __version__,
        },
        "report_type": report_type,
        "generated_at": generated.isoformat(timespec="seconds"),
        "generated_at_local": format_local_datetime(generated),
        "distribution": distro.to_dict(),
        "summary": {
            "overall": _overall_status(results).value,
            "total_checks": len(results),
            "counts": counts,
            **score_info,
        },
        "recommendations": recommendations,
        "checks": [result.to_dict() for result in results],
        "notes": notes,
    }


def _check_dict(
    result: CheckResult | dict[str, Any],
) -> dict[str, Any]:
    if isinstance(result, CheckResult):
        return result.to_dict()
    return result


def _score_text(summary: dict[str, Any]) -> str:
    score = summary.get("score_percent")
    coverage = summary.get("coverage_percent")
    score_str = f"{score:.1f}%" if isinstance(score, (int, float)) else "N/A"
    cov_str = f"{coverage:.1f}%" if isinstance(coverage, (int, float)) else "N/A"
    return (
        f"Evaluated pass rate: {score_str} "
        f"({summary.get('counts', {}).get(Status.OK.value, 0)}/{summary.get('evaluated_checks', 0)} evaluated; "
        f"coverage: {cov_str})"
    )


def render_text(report: dict[str, Any]) -> str:
    """Render a plain-text report suitable for a terminal."""
    tool = report.get("tool", {})
    summary = report.get("summary", {})
    counts = summary.get("counts", {})
    distro = report.get("distribution", {})
    checks = report.get("checks", [])

    lines: list[str] = [
        f"{tool.get('name', TOOL_NAME)} {tool.get('version', __version__)}",
        f"Generated: {report.get('generated_at_local', report.get('generated_at', 'unknown'))}",
        "Distribution: "
        + str(distro.get("pretty_name") or distro.get("name") or "Unknown Linux")
        + (f" (ID: {distro.get('id')}, version: {distro.get('version')})" if distro.get("version") else ""),
        "Report type: " + str(report.get("report_type", "security-audit")),
        "",
        "Read-only local security audit summary (not a penetration test or certification).",
        "",
        f"Overall: {summary.get('overall', 'Unknown')}",
        _score_text(summary),
        "Summary: "
        + " | ".join(f"{status} {counts.get(status, 0)}" for status in (s.value for s in Status)),
        "",
    ]

    recs = report.get("recommendations", [])
    if recs:
        lines.append("Recommended Actions:")
        for rec in recs:
            lines.append(
                textwrap.fill(
                    f"- [{rec.get('check', 'Check')}] {rec.get('action', '')}",
                    width=98,
                    initial_indent="  ",
                    subsequent_indent="    ",
                )
            )
        lines.append("")

    separator = "-" * 78
    for item in checks:
        check = _check_dict(item)
        lines.append(separator)
        lines.append(f"[{check.get('status', 'Unknown')}] {check.get('name', 'Check')}")
        lines.append(
            textwrap.fill(
                f"Finding: {check.get('finding', '')}",
                width=100,
                initial_indent="  ",
                subsequent_indent="    ",
            )
        )
        lines.append(
            textwrap.fill(
                f"Why: {check.get('explanation', '')}",
                width=100,
                initial_indent="  ",
                subsequent_indent="    ",
            )
        )
        check_recs = check.get("recommendations", [])
        if check_recs:
            lines.append("  Recommendations:")
            for rec in check_recs:
                lines.append(
                    textwrap.fill(
                        f"- {rec}",
                        width=98,
                        initial_indent="    ",
                        subsequent_indent="      ",
                    )
                )
        limitations = check.get("limitations", [])
        if limitations:
            lines.append("  Limitations:")
            for limitation in limitations:
                lines.append(
                    textwrap.fill(
                        f"- {limitation}",
                        width=98,
                        initial_indent="    ",
                        subsequent_indent="      ",
                    )
                )
        lines.append("")

    lines.append(separator)
    lines.append("Notes:")
    for note in report.get("notes", []):
        lines.append(
            textwrap.fill(
                f"- {note}",
                width=98,
                initial_indent="  ",
                subsequent_indent="    ",
            )
        )
    lines.append("")
    lines.append(
        "Exit codes: 0 = completed, 1 = needs attention, 2 = usage or unexpected error."
    )
    return "\n".join(lines)


def render_json(report: dict[str, Any]) -> str:
    """Render the report as indented JSON."""
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: dict[str, Any]) -> str:
    """Render a clean Markdown report suitable for documentation or sharing."""
    tool = report.get("tool", {})
    summary = report.get("summary", {})
    counts = summary.get("counts", {})
    distro = report.get("distribution", {})

    distro_name = distro.get("pretty_name") or distro.get("name") or "Unknown Linux"
    lines: list[str] = [
        f"# {tool.get('name', TOOL_NAME)} — Audit Report",
        "",
        f"- **Version:** {tool.get('version', __version__)}",
        f"- **Generated:** {report.get('generated_at_local', report.get('generated_at', 'unknown'))}",
        f"- **Distribution:** {distro_name}",
        f"- **Report type:** {report.get('report_type', 'security-audit')}",
        f"- **Overall status:** `{summary.get('overall', 'Unknown')}`",
        f"- **{_score_text(summary)}**",
        "",
        "> Read-only local security audit summary. Not a penetration test or formal compliance certification.",
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "| --- | ---: |",
    ]
    for status in Status:
        lines.append(f"| {status.value} | {counts.get(status.value, 0)} |")

    recs = report.get("recommendations", [])
    if recs:
        lines.extend(["", "## Prioritized Recommendations", ""])
        for rec in recs:
            lines.append(f"- **{rec.get('check', 'Check')}:** {rec.get('action', '')}")

    lines.extend(["", "## Check Details", ""])
    for item in report.get("checks", []):
        check = _check_dict(item)
        lines.append(f"### [{check.get('status', 'Unknown')}] {check.get('name', 'Check')}")
        lines.append("")
        lines.append(f"**Finding:** {check.get('finding', '')}")
        lines.append("")
        lines.append(f"**Why this matters:** {check.get('explanation', '')}")
        check_recs = check.get("recommendations", [])
        if check_recs:
            lines.append("")
            lines.append("**Recommendations:**")
            for rec in check_recs:
                lines.append(f"- {rec}")
        limitations = check.get("limitations", [])
        if limitations:
            lines.append("")
            lines.append("**Limitations:**")
            for limitation in limitations:
                lines.append(f"- {limitation}")
        lines.append("")

    lines.extend(["## Notes", ""])
    for note in report.get("notes", []):
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _status_slug(label: object) -> str:
    return {
        Status.OK.value: "ok",
        Status.ATTENTION.value: "attention",
        Status.UNKNOWN.value: "unknown",
        Status.NOT_APPLICABLE.value: "not-applicable",
    }.get(str(label), "unknown")


def render_html(report: dict[str, Any]) -> str:
    """Render an escaped, self-contained, print-ready HTML audit report."""
    tool = report.get("tool", {})
    summary = report.get("summary", {})
    counts = summary.get("counts", {})
    distro = report.get("distribution", {})
    notes = report.get("notes", [])
    recs = report.get("recommendations", [])
    overall = summary.get("overall", "Unknown")
    overall_slug = _status_slug(overall)

    score = summary.get("score_percent")
    coverage = summary.get("coverage_percent")
    score_display = f"{score:.1f}%" if isinstance(score, (int, float)) else "N/A"
    coverage_display = f"{coverage:.1f}%" if isinstance(coverage, (int, float)) else "N/A"

    cards: list[str] = []
    for item in report.get("checks", []):
        check = _check_dict(item)
        status_label = check.get("status", "Unknown")
        rec_items = "".join(
            f"<li>{_esc(rec)}</li>" for rec in check.get("recommendations", [])
        )
        rec_block = (
            f"<h4>Recommendations</h4><ul class=\"recs\">{rec_items}</ul>"
            if rec_items
            else ""
        )
        limitations = "".join(
            f"<li>{_esc(limitation)}</li>" for limitation in check.get("limitations", [])
        )
        limitations_block = (
            f"<h4>Limitations</h4><ul>{limitations}</ul>" if limitations else ""
        )
        cards.append(
            f"""<article class="check status-{_status_slug(status_label)}">
  <header class="check-header">
    <h3>{_esc(check.get('name', 'Check'))}</h3>
    <span class="badge">{_esc(status_label)}</span>
  </header>
  <p class="finding">{_esc(check.get('finding', ''))}</p>
  <p class="explanation"><strong>Why this matters:</strong> {_esc(check.get('explanation', ''))}</p>
  {rec_block}
  {limitations_block}
</article>"""
        )

    recs_section = ""
    if recs:
        rec_list = "".join(
            f"<li><strong>{_esc(rec.get('check', 'Check'))}:</strong> {_esc(rec.get('action', ''))}</li>"
            for rec in recs
        )
        recs_section = f"""<section class="summary">
  <h2>Prioritized Recommendations</h2>
  <ul class="action-list">{rec_list}</ul>
</section>"""

    count_items = "".join(
        f'<li><span class="badge status-{status.slug}">{_esc(status.value)}</span> '
        f"<strong>{_esc(counts.get(status.value, 0))}</strong></li>"
        for status in Status
    )
    notes_html = "".join(f"<li>{_esc(note)}</li>" for note in notes)
    distro_text = distro.get("pretty_name") or distro.get("name") or "Unknown Linux"
    distro_meta = []
    if distro.get("id"):
        distro_meta.append(f"ID: {distro.get('id')}")
    if distro.get("version"):
        distro_meta.append(f"version: {distro.get('version')}")
    distro_suffix = f" ({', '.join(distro_meta)})" if distro_meta else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(tool.get('name', TOOL_NAME))} Audit Report</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: #f6f7f9;
  --panel: #ffffff;
  --ink: #1f2933;
  --muted: #52606d;
  --line: #d9e2ec;
  --ok: #166534;
  --ok-bg: #dcfce7;
  --attention: #9a3412;
  --attention-bg: #ffedd5;
  --unknown: #475569;
  --unknown-bg: #e2e8f0;
  --na: #475569;
  --na-bg: #f1f5f9;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #0f172a;
    --panel: #1e293b;
    --ink: #e2e8f0;
    --muted: #a8b3c2;
    --line: #334155;
    --ok-bg: #14351f;
    --attention-bg: #3b1d0d;
    --unknown-bg: #293548;
    --na-bg: #253041;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 2rem 1rem;
  background: var(--bg);
  color: var(--ink);
  font: 16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
}}
main {{ max-width: 980px; margin: 0 auto; }}
header.page-header, .summary, .check {{
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
}}
header.page-header {{ padding: 1.5rem 1.75rem; margin-bottom: 1rem; }}
.header-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; }}
.print-btn {{
  padding: .45rem .9rem;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: transparent;
  color: var(--ink);
  cursor: pointer;
  font-weight: 600;
}}
h1 {{ margin: 0 0 .4rem; font-size: 1.75rem; }}
h2 {{ margin: 0 0 .8rem; font-size: 1.25rem; }}
h3 {{ margin: 0; font-size: 1.08rem; }}
h4 {{ margin: .9rem 0 .35rem; font-size: .92rem; color: var(--muted); }}
p {{ margin: .5rem 0; }}
.meta, .distro {{ color: var(--muted); margin: .2rem 0; }}
.notice {{
  border-left: 4px solid #2563eb;
  background: rgba(37, 99, 235, .08);
  padding: .8rem 1rem;
  margin: 1rem 0 0;
  border-radius: 4px;
}}
.summary {{ padding: 1.25rem 1.75rem; margin-bottom: 1rem; }}
.kpis {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: .75rem;
  margin-bottom: .9rem;
}}
.kpi {{
  border: 1px solid var(--line);
  border-radius: 10px;
  padding: .75rem 1rem;
}}
.kpi-label {{ font-size: .82rem; color: var(--muted); display: block; }}
.kpi-value {{ font-size: 1.35rem; font-weight: 700; }}
.summary .counts {{ list-style: none; padding: 0; margin: 0; display: flex; flex-wrap: wrap; gap: .5rem 1.25rem; }}
.action-list {{ margin: 0; padding-left: 1.35rem; }}
.action-list li {{ margin: .35rem 0; }}
.check {{ padding: 1.2rem 1.5rem; margin-bottom: .8rem; break-inside: avoid; }}
.check-header {{ display: flex; gap: 1rem; align-items: center; justify-content: space-between; }}
.badge {{
  display: inline-block;
  padding: .15rem .55rem;
  border-radius: 999px;
  font-size: .82rem;
  font-weight: 650;
  white-space: nowrap;
}}
.badge.status-ok, .status-ok .badge, .kpi-value.status-ok {{ background: var(--ok-bg); color: var(--ok); padding: .1rem .5rem; border-radius: 8px; }}
.badge.status-attention, .status-attention .badge, .kpi-value.status-attention {{ background: var(--attention-bg); color: var(--attention); padding: .1rem .5rem; border-radius: 8px; }}
.badge.status-unknown, .status-unknown .badge, .kpi-value.status-unknown {{ background: var(--unknown-bg); color: var(--unknown); padding: .1rem .5rem; border-radius: 8px; }}
.badge.status-not-applicable, .status-not-applicable .badge {{ background: var(--na-bg); color: var(--na); }}
.finding {{ font-size: 1.04rem; font-weight: 600; }}
.explanation {{ color: var(--muted); }}
ul {{ padding-left: 1.35rem; }}
.check ul li {{ margin: .25rem 0; color: var(--muted); }}
.check ul.recs li {{ color: var(--ink); }}
footer {{ color: var(--muted); font-size: .9rem; margin-top: 1.5rem; }}
@media print {{
  body {{ background: #ffffff; color: #000000; padding: 0; }}
  .print-btn {{ display: none; }}
}}
@media (max-width: 600px) {{
  body {{ padding: 1rem .6rem; }}
  header.page-header, .summary, .check {{ padding: 1rem; }}
  .header-top, .check-header {{ align-items: flex-start; flex-direction: column; gap: .4rem; }}
}}
</style>
</head>
<body>
<main>
<header class="page-header">
  <div class="header-top">
    <div>
      <h1>{_esc(tool.get('name', TOOL_NAME))}</h1>
      <p class="meta">Version {_esc(tool.get('version', __version__))} &middot; Generated {_esc(report.get('generated_at_local', report.get('generated_at', 'unknown')))}</p>
      <p class="distro">Distribution: {_esc(distro_text)}{_esc(distro_suffix)}</p>
    </div>
    <button type="button" class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </div>
  <div class="notice">Read-only local security audit summary. Not a penetration test or formal compliance certification.</div>
</header>
<section class="summary">
  <h2>Audit Summary</h2>
  <div class="kpis">
    <div class="kpi">
      <span class="kpi-label">Overall Status</span>
      <span class="kpi-value status-{overall_slug}">{_esc(overall)}</span>
    </div>
    <div class="kpi">
      <span class="kpi-label">Evaluated Pass Rate</span>
      <span class="kpi-value">{_esc(score_display)}</span>
    </div>
    <div class="kpi">
      <span class="kpi-label">Check Coverage</span>
      <span class="kpi-value">{_esc(coverage_display)}</span>
    </div>
    <div class="kpi">
      <span class="kpi-label">Total Checks</span>
      <span class="kpi-value">{_esc(summary.get('total_checks', 0))}</span>
    </div>
  </div>
  <ul class="counts">{count_items}</ul>
</section>
{recs_section}
<section aria-label="Checks">
{''.join(cards)}
</section>
<footer>
  <h2>Notes</h2>
  <ul>{notes_html}</ul>
  <p>Report type: {_esc(report.get('report_type', 'security-audit'))}</p>
</footer>
</main>
</body>
</html>
"""


def render_report(report: dict[str, Any], output_format: str) -> str:
    """Dispatch to the requested renderer."""
    if output_format == "text":
        return render_text(report)
    if output_format == "json":
        return render_json(report)
    if output_format == "markdown":
        return render_markdown(report)
    if output_format == "html":
        return render_html(report)
    raise ValueError(f"Unsupported report format: {output_format}")


def write_report(path: str | Path, content: str) -> Path:
    """Atomically write a report and set restrictive permissions (0600)."""
    destination = Path(os.path.expanduser(str(path)))
    destination = Path(os.path.abspath(destination))
    if not destination.parent.is_dir():
        raise ReportWriteError(
            f"Output directory does not exist: {destination.parent}"
        )
    if destination.is_symlink():
        raise ReportWriteError(
            f"Refusing to write a report through a symbolic link: {destination}"
        )
    if destination.exists() and not destination.is_file():
        raise ReportWriteError(
            f"Output destination is not a regular file: {destination}"
        )

    descriptor = None
    temp_name = None
    try:
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
        )
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            descriptor = None
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), 0o600)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, destination)
        temp_name = None
    except OSError as exc:
        raise ReportWriteError(
            f"Could not write report to {destination}: {exc.strerror or exc}"
        ) from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return destination


def write_all_reports(
    report: dict[str, Any],
    output_dir: str | Path,
    prefix: str = "audit_report",
) -> dict[str, Path]:
    """Generate and save HTML, JSON, Markdown, and text reports in ``output_dir``."""
    target_dir = Path(os.path.abspath(os.path.expanduser(str(output_dir))))
    if target_dir.is_symlink():
        raise ReportWriteError(
            f"Refusing to write reports into a symbolic-link directory: {target_dir}"
        )
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportWriteError(
            f"Could not create output directory {target_dir}: {exc.strerror or exc}"
        ) from exc

    formats = (
        ("html", "html"),
        ("json", "json"),
        ("markdown", "md"),
        ("text", "txt"),
    )
    saved: dict[str, Path] = {}
    for fmt, ext in formats:
        content = render_report(report, fmt)
        saved[fmt] = write_report(target_dir / f"{prefix}.{ext}", content)
    return saved
