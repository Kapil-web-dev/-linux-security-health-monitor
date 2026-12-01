"""Standalone Web Dashboard & Collector Server (Python standard library).

Supports:
- ``--demo`` mode using 100% fictional data (never reads local host data).
- Real or anonymized local audit runs from the browser UI.
- Receiving sanitized JSON audit reports pushed from any Linux or Windows host.
- Downloading any stored report in HTML, JSON, Markdown, or TXT formats.
- Optional Bearer token authentication (mandatory when binding non-loopback)
  so it can be safely exposed behind an SSH or Cloudflare tunnel.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import TOOL_NAME, __version__
from .anonymize import anonymize_report, build_demo_report
from .checks import run_all_checks
from .models import CheckSettings
from .report import build_report, render_report
from .system import detect_distribution

MAX_UPLOAD_BYTES = 2_000_000
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_EXT_MAP = {
    "html": ("html", "text/html; charset=utf-8"),
    "json": ("json", "application/json; charset=utf-8"),
    "markdown": ("md", "text/markdown; charset=utf-8"),
    "text": ("txt", "text/plain; charset=utf-8"),
}


class ServerError(Exception):
    """Raised when server storage or client upload fails."""


def default_server_data_dir() -> Path:
    """Return an OS-appropriate runtime folder outside any git repository."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "linux-security-monitor" / "server-reports"
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else (Path.home() / ".local" / "share")
    return base / "linux-security-monitor" / "server-reports"


def is_loopback_host(host: str) -> bool:
    clean = host.strip().strip("[]").lower()
    return clean in {"127.0.0.1", "::1", "localhost"}


def validate_report_payload(payload: Any) -> dict[str, Any]:
    """Validate minimal structure of an uploaded audit report JSON."""
    if not isinstance(payload, dict):
        raise ValueError("Report payload must be a JSON object.")
    for key in ("summary", "checks", "distribution"):
        if key not in payload:
            raise ValueError(f"Missing required field: {key}")
    if not isinstance(payload["summary"], dict) or not isinstance(payload["checks"], list):
        raise ValueError("Invalid 'summary' or 'checks' structure.")
    if not isinstance(payload["distribution"], dict):
        raise ValueError("Invalid 'distribution' structure.")
    return payload


class ReportStore:
    """File-backed JSON report storage inside a dedicated runtime directory."""

    def __init__(self, data_dir: Path | str) -> None:
        self.data_dir = Path(os.path.abspath(os.path.expanduser(str(data_dir))))
        if self.data_dir.is_symlink():
            raise ServerError(f"Refusing to use symlinked data directory: {self.data_dir}")
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, report_id: str) -> Path:
        if not _SAFE_ID_RE.match(report_id):
            raise ServerError("Invalid report ID.")
        return self.data_dir / f"{report_id}.json"

    def save(self, report: dict[str, Any]) -> str:
        validate_report_payload(report)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        report_id = f"{stamp}-{secrets.token_hex(3)}"
        target = self._path_for(report_id)
        payload = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

        fd = None
        tmp_name = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{report_id}.", suffix=".tmp", dir=str(self.data_dir)
            )
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                fd = None
                if hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), 0o600)
                handle.write(payload)
                handle.flush()
            os.replace(tmp_name, target)
            tmp_name = None
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        return report_id

    def get(self, report_id: str) -> dict[str, Any] | None:
        path = self._path_for(report_id)
        if not path.is_file() or path.is_symlink():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            return validate_report_payload(data)
        except (OSError, ValueError, json.JSONDecodeError):
            return None

    def list_summaries(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        files = sorted(
            (p for p in self.data_dir.glob("*.json") if p.is_file() and not p.is_symlink()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for path in files:
            report_id = path.stem
            if not _SAFE_ID_RE.match(report_id):
                continue
            data = self.get(report_id)
            if data is None:
                continue
            summary = data.get("summary", {})
            distro = data.get("distribution", {})
            items.append(
                {
                    "id": report_id,
                    "host_label": data.get("host_label") or ("demo-node" if data.get("demo") else "host"),
                    "generated_at_local": data.get("generated_at_local", data.get("generated_at", "")),
                    "distribution": distro.get("pretty_name") or distro.get("name") or "Unknown",
                    "overall": summary.get("overall", "Unknown"),
                    "score_percent": summary.get("score_percent"),
                    "counts": summary.get("counts", {}),
                    "demo": bool(data.get("demo", False)),
                    "anonymized": bool(data.get("anonymized", False)),
                }
            )
        return items


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    data_dir: Path | None = None
    demo_mode: bool = False
    anonymize_local: bool = True
    token: str | None = None


def _dashboard_html(demo_mode: bool, auth_required: bool) -> str:
    mode_label = (
        "DEMO MODE (Fictional Data Only — Zero Host Data Read)"
        if demo_mode
        else "COLLECTOR & AUDIT SERVER (No Local Data Stored in Repo)"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{TOOL_NAME} — Web Server</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: #0f172a;
  --panel: #1e293b;
  --ink: #e2e8f0;
  --muted: #94a3b8;
  --line: #334155;
  --accent: #38bdf8;
  --ok: #22c55e;
  --attn: #f59e0b;
  --unk: #94a3b8;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 2rem 1rem; background: var(--bg); color: var(--ink); font: 15px/1.5 system-ui, -apple-system, sans-serif; }}
main {{ max-width: 1080px; margin: 0 auto; }}
.card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 1.25rem 1.5rem; margin-bottom: 1rem; }}
h1, h2 {{ margin: 0 0 .5rem; }}
.muted {{ color: var(--muted); }}
.row {{ display: flex; flex-wrap: wrap; gap: .75rem; align-items: center; }}
button, select, input {{
  font: inherit;
  padding: .5rem .9rem;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: #0b1220;
  color: var(--ink);
}}
button.primary {{ background: #0284c7; border-color: #0284c7; color: #fff; cursor: pointer; font-weight: 600; }}
button.secondary {{ cursor: pointer; }}
table {{ width: 100%; border-collapse: collapse; margin-top: .75rem; }}
th, td {{ text-align: left; padding: .6rem .5rem; border-bottom: 1px solid var(--line); vertical-align: middle; }}
.pill {{ display: inline-block; padding: .15rem .55rem; border-radius: 999px; font-size: .8rem; font-weight: 600; background: #334155; }}
.pill.ok {{ color: #bbf7d0; background: #14532d; }}
.pill.attn {{ color: #fde68a; background: #78350f; }}
.links a {{ color: var(--accent); margin-right: .55rem; text-decoration: none; font-weight: 600; cursor: pointer; }}
.links a:hover {{ text-decoration: underline; }}
#status-msg {{ margin-top: .6rem; color: var(--accent); min-height: 1.2em; }}
.hidden {{ display: none; }}
</style>
</head>
<body>
<main>
  <section class="card">
    <h1>{TOOL_NAME} <small class="muted">v{__version__}</small></h1>
    <p class="muted">{mode_label}</p>
    <div id="auth-box" class="row {'hidden' if not auth_required else ''}" style="margin-top:.75rem">
      <input id="token-input" type="password" placeholder="Enter server Bearer token" size="32">
      <button class="primary" id="save-token-btn" type="button">Unlock Server</button>
    </div>
    <div class="row" style="margin-top:.85rem">
      <button class="primary" id="run-btn" type="button">{'Generate Demo Audit' if demo_mode else 'Run Local Audit (Anonymized)'}</button>
      <label class="secondary" style="display:inline-flex;align-items:center;gap:.4rem;cursor:pointer">
        <span>Upload JSON Report:</span>
        <input id="upload-input" type="file" accept=".json,application/json">
      </label>
      <button class="secondary" id="refresh-btn" type="button">Refresh</button>
    </div>
    <div id="status-msg"></div>
  </section>

  <section class="card">
    <h2>Stored &amp; Downloadable Audit Reports</h2>
    <p class="muted">Reports are stored outside the code repository. Download any report in HTML, JSON, Markdown, or TXT.</p>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Host / Mode</th>
          <th>Distribution</th>
          <th>Overall</th>
          <th>Pass Rate</th>
          <th>Generated</th>
          <th>Download</th>
        </tr>
      </thead>
      <tbody id="reports-body"></tbody>
    </table>
  </section>
</main>
<script>
const AUTH_REQUIRED = {'true' if auth_required else 'false'};
let TOKEN = sessionStorage.getItem('lshm_token') || '';

function setStatus(msg) {{
  document.getElementById('status-msg').textContent = msg;
}}

function authHeaders(extra) {{
  const h = Object.assign({{}}, extra || {{}});
  if (TOKEN) h['Authorization'] = 'Bearer ' + TOKEN;
  return h;
}}

async function downloadFormat(id, fmt) {{
  setStatus('Preparing ' + fmt.toUpperCase() + ' download...');
  const res = await fetch('/api/reports/' + encodeURIComponent(id) + '/download/' + encodeURIComponent(fmt), {{
    headers: authHeaders()
  }});
  if (!res.ok) {{
    setStatus('Download failed (' + res.status + '). Check server token.');
    return;
  }}
  const blob = await res.blob();
  const ext = fmt === 'markdown' ? 'md' : (fmt === 'text' ? 'txt' : fmt);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'lshm_report_' + id + '.' + ext;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  setStatus('Downloaded lshm_report_' + id + '.' + ext);
}}

function makeCell(text) {{
  const td = document.createElement('td');
  td.textContent = text;
  return td;
}}

async function loadReports() {{
  const res = await fetch('/api/reports', {{ headers: authHeaders() }});
  const body = document.getElementById('reports-body');
  body.textContent = '';
  if (res.status === 401) {{
    setStatus('Server token required. Enter your Bearer token above.');
    return;
  }}
  if (!res.ok) {{
    setStatus('Could not load reports (' + res.status + ').');
    return;
  }}
  const data = await res.json();
  const list = data.reports || [];
  if (!list.length) {{
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.className = 'muted';
    td.textContent = 'No reports yet. Click the audit button above or push a report from any device.';
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }}
  for (const item of list) {{
    const tr = document.createElement('tr');
    tr.appendChild(makeCell(item.id));
    const tag = item.demo ? ' (demo)' : (item.anonymized ? ' (masked)' : '');
    tr.appendChild(makeCell((item.host_label || 'host') + tag));
    tr.appendChild(makeCell(item.distribution || 'Unknown'));

    const statusTd = document.createElement('td');
    const pill = document.createElement('span');
    const overall = item.overall || 'Unknown';
    pill.className = 'pill ' + (overall === 'OK' ? 'ok' : (overall === 'Needs attention' ? 'attn' : ''));
    pill.textContent = overall;
    statusTd.appendChild(pill);
    tr.appendChild(statusTd);

    const score = typeof item.score_percent === 'number' ? item.score_percent.toFixed(1) + '%' : 'N/A';
    tr.appendChild(makeCell(score));
    tr.appendChild(makeCell(item.generated_at_local || ''));

    const dlTd = document.createElement('td');
    dlTd.className = 'links';
    for (const [fmt, label] of [['html', 'HTML'], ['json', 'JSON'], ['markdown', 'MD'], ['text', 'TXT']]) {{
      const a = document.createElement('a');
      a.href = '#';
      a.textContent = label;
      a.addEventListener('click', (ev) => {{ ev.preventDefault(); downloadFormat(item.id, fmt); }});
      dlTd.appendChild(a);
    }}
    tr.appendChild(dlTd);
    body.appendChild(tr);
  }}
}}

document.getElementById('save-token-btn').addEventListener('click', () => {{
  TOKEN = document.getElementById('token-input').value.trim();
  sessionStorage.setItem('lshm_token', TOKEN);
  setStatus('Token saved for this browser tab.');
  loadReports();
}});

document.getElementById('refresh-btn').addEventListener('click', loadReports);

document.getElementById('run-btn').addEventListener('click', async () => {{
  setStatus('Running read-only audit...');
  const res = await fetch('/api/run-audit', {{ method: 'POST', headers: authHeaders() }});
  if (!res.ok) {{
    setStatus('Audit failed (' + res.status + ').');
    return;
  }}
  const created = await res.json();
  setStatus('Created report ' + created.id);
  await loadReports();
}});

document.getElementById('upload-input').addEventListener('change', async (ev) => {{
  const file = ev.target.files[0];
  if (!file) return;
  const text = await file.text();
  setStatus('Uploading JSON report...');
  const res = await fetch('/api/reports', {{
    method: 'POST',
    headers: authHeaders({{'Content-Type': 'application/json'}}),
    body: text
  }});
  if (!res.ok) {{
    setStatus('Upload rejected (' + res.status + ').');
    return;
  }}
  const created = await res.json();
  setStatus('Uploaded report ' + created.id);
  ev.target.value = '';
  await loadReports();
}});

if (!AUTH_REQUIRED || TOKEN) loadReports();
</script>
</body>
</html>
"""


def create_http_server(config: ServerConfig) -> tuple[ThreadingHTTPServer, str | None]:
    """Build the configured ThreadingHTTPServer and return ``(server, effective_token)``."""
    data_dir = config.data_dir or default_server_data_dir()
    store = ReportStore(data_dir)
    effective_token = config.token or os.environ.get("LSHM_SERVER_TOKEN") or None
    if not is_loopback_host(config.host) and not effective_token:
        effective_token = secrets.token_urlsafe(24)

    if config.demo_mode and not store.list_summaries():
        store.save(build_demo_report())

    class Handler(BaseHTTPRequestHandler):
        server_version = f"LSHM/{__version__}"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            body = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            if not effective_token:
                return True
            auth = self.headers.get("Authorization", "")
            candidate = ""
            if auth.lower().startswith("bearer "):
                candidate = auth[7:].strip()
            elif self.headers.get("X-LSHM-Token"):
                candidate = self.headers.get("X-LSHM-Token", "").strip()
            else:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                candidate = (qs.get("token") or [""])[0]
            return bool(candidate) and hmac.compare_digest(candidate, effective_token)

        def _require_auth(self) -> bool:
            if self._authorized():
                return True
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized. Provide Bearer token."})
            return False

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path

            if route == "/":
                page = _dashboard_html(config.demo_mode, bool(effective_token)).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(page)
                return

            if route == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "tool": TOOL_NAME,
                        "version": __version__,
                        "demo_mode": config.demo_mode,
                        "auth_required": bool(effective_token),
                    },
                )
                return

            if not self._require_auth():
                return

            if route == "/api/reports":
                self._send_json(HTTPStatus.OK, {"reports": store.list_summaries()})
                return

            parts = [part for part in route.split("/") if part]
            if len(parts) == 3 and parts[:2] == ["api", "reports"]:
                report_id = parts[2]
                if not _SAFE_ID_RE.match(report_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid report ID."})
                    return
                report = store.get(report_id)
                if report is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Report not found."})
                    return
                self._send_json(HTTPStatus.OK, report)
                return

            if len(parts) == 5 and parts[:2] == ["api", "reports"] and parts[3] == "download":
                report_id, fmt = parts[2], parts[4]
                if not _SAFE_ID_RE.match(report_id) or fmt not in _EXT_MAP:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid report ID or format."})
                    return
                report = store.get(report_id)
                if report is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Report not found."})
                    return
                ext, mime = _EXT_MAP[fmt]
                rendered = render_report(report, fmt).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(rendered)))
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="lshm_report_{report_id}.{ext}"',
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(rendered)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path

            if not self._require_auth():
                return

            if route == "/api/run-audit":
                if config.demo_mode:
                    report = build_demo_report()
                else:
                    distro = detect_distribution()
                    results = run_all_checks(distro, CheckSettings())
                    report = build_report(results, distro, report_type="server-audit")
                    if config.anonymize_local:
                        report = anonymize_report(report)
                report_id = store.save(report)
                self._send_json(HTTPStatus.CREATED, {"id": report_id, "summary": report["summary"]})
                return

            if route == "/api/reports":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length."})
                    return
                if length <= 0 or length > MAX_UPLOAD_BYTES:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Payload size must be between 1 and {MAX_UPLOAD_BYTES} bytes."},
                    )
                    return
                raw = self.rfile.read(length)
                try:
                    payload = json.loads(raw.decode("utf-8", errors="replace"))
                    validate_report_payload(payload)
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                report_id = store.save(payload)
                self._send_json(HTTPStatus.CREATED, {"id": report_id})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    httpd = ThreadingHTTPServer((config.host, config.port), Handler)
    return httpd, effective_token


def upload_report_to_server(
    report: dict[str, Any],
    server_url: str,
    token: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Upload a JSON audit report to an ``lshm serve`` collector URL."""
    parsed = urllib.parse.urlparse(server_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ServerError("Server URL must start with http:// or https://")

    path = parsed.path.rstrip("/")
    if not path.endswith("/api/reports"):
        path = f"{path}/api/reports"
    endpoint = urllib.parse.urlunparse(parsed._replace(path=path, query="", fragment=""))

    body = json.dumps(report, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8"}
    effective_token = token or os.environ.get("LSHM_SERVER_TOKEN")
    if effective_token:
        headers["Authorization"] = f"Bearer {effective_token}"

    request = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        raise ServerError(f"Server returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise ServerError(f"Could not reach server {endpoint}: {exc.reason}") from exc
    except OSError as exc:
        raise ServerError(f"Upload failed: {exc}") from exc
