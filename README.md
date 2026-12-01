# Linux Security Health Monitor

A beginner-friendly, read-only Python command-line tool that runs informational health checks on the local Linux system, explains each finding in plain language, and exports clean **Text**, **JSON**, or **HTML** reports.

> **Important:** These are **informational checks, not a complete security audit**.
> A passing (`OK`) result does not mean a system is immune to attack, and an `Unknown` result means the tool could not reliably inspect something without extra permissions or distribution-specific tools.

---

## Safety Guarantees

This project is designed around strict read-only safety rules:

- **Read-only system checks:** Never modifies system settings, starts or stops services, installs packages, edits configuration files, or deletes files.
- **No `sudo` by default (optional `--use-sudo`):** Never runs `sudo` unless you explicitly pass `--use-sudo` (or run `sudo lshm ...`). With `--use-sudo`, the OS `sudo` command prompts you directly on your terminal (`sudo -v`)—Python never reads or stores your password—and runs only an allowlist of strictly read-only inspection commands.
- **Local only:** Never scans remote hosts or networks.
- **Safe subprocesses:** All external commands run with explicit argument lists (`shell=False`), timeouts, and bounded output.
- **Privacy-preserving logs:** Authentication checks only count aggregate failed-login totals; raw log lines, usernames, and IP addresses are never included in reports.
- **No `/etc/shadow` access:** Administrator account checks read `/etc/group` and `/etc/passwd` only and never print password hashes or sensitive account fields.
- **Safe file integrity baselines:** Baselines are created only when you explicitly run `integrity baseline --path ... --output ...`, default to mode `0600`, refuse to overwrite existing baselines without `--overwrite`, and do not follow symbolic links.

---

## Requirements

- **Python 3.10 or newer** (uses only the Python standard library — **zero external runtime dependencies**)
- **Linux** (full 14-check security audit) and **Windows** (file integrity, disk space, CLI, and report generation; Linux-only checks report `Not applicable`)

---

## Setup & Installation

### Option 1: One-command install over the internet (Linux / WSL)

```bash
curl -fsSL https://raw.githubusercontent.com/Kapil-web-dev/-linux-security-health-monitor/main/install.sh | sh
```

### Option 2: One-command install on Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/Kapil-web-dev/-linux-security-health-monitor/main/install.ps1 | iex
```

*(Installs into `%LOCALAPPDATA%\linux-security-monitor` and adds `lshm` and `linux-security-monitor` to your User `PATH` with no Administrator privileges required. Remove later with `.\uninstall.ps1`.)*

### Option 3: Install directly from GitHub with `pipx` or `pip` (Linux & Windows)

```bash
# Recommended isolated CLI install (Linux & Windows)
pipx install git+https://github.com/Kapil-web-dev/-linux-security-health-monitor.git

# Or with pip
pip install git+https://github.com/Kapil-web-dev/-linux-security-health-monitor.git
```

### Option 4: Install from a local clone (offline)

```bash
cd linux-security-health-monitor
./install.sh          # Linux/WSL (installs to ~/.local/bin, no sudo)
# or on Windows PowerShell: .\install.ps1
```

If `~/.local/bin` is not already in your Linux `PATH`, add it once to `~/.bashrc` or `~/.zshrc`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Afterward, run `lshm` or `linux-security-monitor` from **any directory**. To remove later, run `./uninstall.sh` (Linux) or `.\uninstall.ps1` (Windows).

### Option 5: Editable virtual environment (development)

```bash
cd linux-security-health-monitor
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
pip install --no-build-isolation --no-deps -e .
```

---

## Usage & Examples

### 0. Interactive CLI mode (run with no arguments)

Typing `lshm` (or `linux-security-monitor`) with no arguments opens an interactive CLI prompt where you can run slash commands:

```bash
lshm
```

Inside the interactive shell:

- `/audit [output_dir]` — run the full 14-check audit and export HTML, JSON, Markdown, and text reports
- `/check` — run all read-only system checks
- `/status` — show a compact one-line status table
- `/report <text|json|markdown|html> <file>` — save a single report
- `/baseline ~/Documents baseline.json` — create a SHA-256 baseline
- `/compare ~/Documents baseline.json` — compare directory against a baseline
- `/config min-free 20` — adjust thresholds for the current session
- `/doctor` — inspect visible tools, Python version, and log access
- `/help` / `/exit` — show help or quit

### 1. Run a full security audit and generate all downloadable reports

Run all 14 read-only security checks, calculate an informational pass rate, list prioritized recommendations, and export **HTML** (with a Print/Save PDF button), **JSON**, **Markdown**, and **TXT** reports into `./audit-reports/`:

```bash
# Run all 14 checks with elevated read-only visibility (prompts via OS sudo once)
lshm audit --use-sudo --output-dir ./audit-reports

# Custom output directory and filename prefix
lshm audit --output-dir ./audit-reports

# Demo mode (100% fictional data, zero local data read)
lshm audit --demo --output-dir ./demo-reports

# Anonymize local usernames/paths and upload to a collector server
lshm audit --anonymize --upload http://127.0.0.1:8787 --token YOUR_TOKEN
```

### 2. Separate Web Dashboard, Collector Server & Tunnels (`lshm serve`)

Run a standalone web dashboard and JSON report collector server (using only Python's standard library). Stored reports live outside the repository (under `~/.local/share/linux-security-monitor/server-reports` on Linux or `%LOCALAPPDATA%\linux-security-monitor\server-reports` on Windows):

```bash
# Public/portfolio demo mode (fictional data only — never reads your host)
lshm serve --demo --host 127.0.0.1 --port 8787

# Collector + anonymized local audit mode with Bearer token protection
lshm serve --host 127.0.0.1 --port 8787 --token "replace-with-strong-token"
```

Push a saved report from any Linux or Windows machine to the server:

```bash
lshm push report.json --server http://127.0.0.1:8787 --token "replace-with-strong-token" --anonymize
```

#### Exposing securely over a Tunnel

Keep `lshm serve` bound to `127.0.0.1:8787` with `--token` set, and forward it using a standard tunnel:

- **SSH Reverse Tunnel:**
  ```bash
  ssh -R 8787:127.0.0.1:8787 user@your-vps.example.com
  ```
- **Cloudflare Quick Tunnel:**
  ```bash
  cloudflared tunnel --url http://127.0.0.1:8787
  ```
- **Systemd User Service:** See [`deploy/lshm-server.service`](deploy/lshm-server.service).

Optionally include an existing file-integrity baseline in the full audit:

```bash
lshm audit \
  --output-dir ./audit-reports \
  --integrity-path ~/Documents \
  --integrity-baseline baseline.json
```

### 3. Run system health checks directly

Print a concise summary to the terminal:

```bash
lshm check
# or: python3 -m linux_security_monitor check
```

Check which system tools and logs are readable by your user:

```bash
lshm doctor
```

Customize thresholds:

```bash
python3 -m linux_security_monitor check \
  --min-free-percent 20 \
  --failed-login-hours 48 \
  --failed-login-threshold 5
```

Save a JSON report or a self-contained HTML report (written with `0600` permissions; parent directory must exist):

```bash
python3 -m linux_security_monitor check --format json --output report.json
python3 -m linux_security_monitor check --format html --output report.html
```

### 2. File integrity baseline and comparison

Create a SHA-256 baseline for one or more directories:

```bash
python3 -m linux_security_monitor integrity baseline \
  --path ~/Documents \
  --output baseline.json
```

Monitor multiple directories by repeating `--path`:

```bash
python3 -m linux_security_monitor integrity baseline \
  --path ~/Documents \
  --path ~/Projects \
  --output baseline.json
```

Compare current files against the saved baseline later:

```bash
python3 -m linux_security_monitor integrity compare \
  --path ~/Documents \
  --baseline baseline.json
```

To intentionally replace an existing baseline file, you must pass `--overwrite`:

```bash
python3 -m linux_security_monitor integrity baseline \
  --path ~/Documents \
  --output baseline.json \
  --overwrite
```

> **Trustworthiness note:** A hash baseline is only trustworthy if the baseline file itself (`baseline.json`) is protected from unauthorized modification (for example, stored in a read-only or separate location). Anyone who can modify both the monitored files and `baseline.json` can hide changes.

---

## Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Checks completed with no `Needs attention` findings (or integrity comparison found no differences or scan gaps). |
| `1` | One or more checks reported `Needs attention` (or integrity comparison detected added, removed, changed, or unreadable files). |
| `2` | Invalid command-line usage, refused overwrite, unreadable baseline/path, or unexpected error. |

---

## Supported Checks & Limitations

Every check reports one of four clear statuses: `OK`, `Needs attention`, `Unknown`, or `Not applicable`.

1. **Disk space** (`checks/disk.py`)
   - Reads `/proc/self/mounts` and uses Python's `shutil.disk_usage()` to inspect local, persistent filesystems (such as `ext4`, `xfs`, `btrfs`, `zfs`, `vfat`).
   - Automatically skips virtual, temporary, container, snapshot, and duplicate bind mounts (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`, Docker/Snap mounts).
   - Flags any mounted filesystem below `--min-free-percent` (default: `15%` free).

2. **Firewall status** (`checks/firewall.py`)
   - Queries read-only status tools: `ufw status`, `firewall-cmd --state`, and `nft list ruleset`.
   - Never assumes that an installed firewall command means filtering is active.
   - Reports `Unknown` if status cannot be queried (for example, `nft list ruleset` commonly requires root privileges on Linux).

3. **Automatic security updates** (`checks/updates.py`)
   - Uses `/etc/os-release` to choose distribution-appropriate read-only indicators:
     - Debian/Ubuntu/Kali: checks `/etc/apt/apt.conf.d/20auto-upgrades`, `dpkg-query` for `unattended-upgrades`, and `apt-daily-upgrade.timer`.
     - Fedora/RHEL/CentOS: checks `/etc/dnf/automatic.conf`, `rpm` for `dnf-automatic`, and `dnf-automatic.timer`.
   - Reports `Unknown` on unsupported distributions or when configuration files are absent/unreadable.

4. **Administrator accounts** (`checks/admins.py`)
   - Reads `/etc/group` and `/etc/passwd` to find members of `sudo` or `wheel` (including primary GID matches) and UID `0` accounts.
   - Never reads `/etc/shadow` and never exposes password hashes, shells, or home directories.
   - *Limitation:* Local group membership is only an indicator; `sudoers` rules, `polkit`, `doas`, or centralized directory services (LDAP/SSSD) can alter effective access.

5. **SSH server status** (`checks/ssh.py`)
   - Checks whether `sshd` is installed (including `/usr/sbin`) and whether `ssh`/`sshd` units are active via `systemctl is-active` or running via `pgrep -x sshd`.
   - Clearly distinguishes **not installed** (`Not applicable`), **inactive** (`OK`), **active** (`OK`), and **unable to determine** (`Unknown`).
   - Gracefully handles container/WSL environments where systemd is not running as PID 1.
   - Does not read `/etc/ssh/sshd_config` or open network connections.

6. **Failed-login summary** (`checks/logins.py`)
   - Reads a bounded tail (last 2 MB) of `/var/log/auth.log` or `/var/log/secure` when readable, falling back to a bounded `journalctl` query filtered to auth facilities (`SYSLOG_FACILITY=4` and `10`) when log files are absent or unreadable.
   - Counts entries within `--failed-login-hours` (default: `24` hours) and flags counts at or above `--failed-login-threshold` (default: `10`).
   - Supports both ISO-8601 and traditional syslog timestamps (including year-rollover handling). Entries with unparseable timestamps are counted separately and clearly labeled (`Unknown` status if timestamps are incomplete).
   - **Never** includes raw log lines, usernames, or IP addresses in output.

7. **Mandatory access control** (`checks/mac.py`)
   - Checks AppArmor (`/sys/module/apparmor/parameters/enabled` or `aa-status`) and SELinux (`/sys/fs/selinux/enforce` or `getenforce`).

8. **PATH & account hygiene** (`checks/path_hygiene.py`)
   - Verifies `$PATH` has no `.`/empty entries or unprotected world-writable directories, and verifies `/etc/passwd` has no extra UID `0` accounts or empty password markers.

9. **Sensitive file permissions** (`checks/permissions.py`)
   - Uses `os.stat()` metadata only (never opens `/etc/shadow` or private keys) to audit permissions on `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, and `~/.ssh/*`.

10. **SSH hardening config** (`checks/ssh_config.py`)
    - Audits `/etc/ssh/sshd_config` (when `sshd` is installed and readable) for `PermitRootLogin`, `PermitEmptyPasswords`, `PasswordAuthentication`, and `X11Forwarding`.

11. **Listening network ports** (`checks/ports.py`)
    - Uses `ss -tuln` or `/proc/net/*` to inspect local listening sockets only (no remote scanning), distinguishing loopback-only vs network-exposed listeners and flagging risky/unencrypted protocols.

12. **Kernel & sysctl hardening** (`checks/sysctl_hardening.py`)
    - Reads `/proc/sys/*` for ASLR, `kptr_restrict`, `dmesg_restrict`, protected symlinks/hardlinks, TCP SYN cookies, and ICMP redirect protections.

13. **Sudoers privilege policy** (`checks/sudo_policy.py`)
    - Audits `/etc/sudoers` and `/etc/sudoers.d/*` (when readable or via `--use-sudo`) for `NOPASSWD` and `!authenticate` rules.

14. **System services health** (`checks/services.py`)
    - Queries `systemctl --failed` (when systemd is PID 1) to highlight broken system daemons.

15. **File integrity** (`integrity.py`)
   - Computes SHA-256 hashes of regular files inside user-selected directories without following symbolic links (`followlinks=False` and `O_NOFOLLOW`).
   - Safely handles unreadable files and files modified mid-read.
   - Reports **Added (`A`)**, **Removed (`R`)**, **Changed (`C`)**, and **Skipped (`?`)** files.

---

## Linux Distribution Differences

Linux distributions organize administration tools differently. Here is how this tool adapts:

| Area | Debian / Ubuntu / Kali | Fedora / RHEL / Rocky | Arch / openSUSE / Other |
| --- | --- | --- | --- |
| **Distro Detection** | `ID` / `ID_LIKE=debian` in `/etc/os-release` | `ID` / `ID_LIKE=fedora` or `rhel` | Detected via `/etc/os-release` |
| **Firewall** | Often `ufw` or `nftables` | Often `firewalld` (`firewall-cmd`) or `nftables` | `nft` or other tools |
| **Auto Updates** | `unattended-upgrades` + `/etc/apt/apt.conf.d/20auto-upgrades` | `dnf-automatic` + `/etc/dnf/automatic.conf` | Reports `Unknown` (avoids guessing) |
| **Admin Group** | Usually `sudo` | Usually `wheel` | Usually `wheel` (if present) |
| **SSH Service Unit** | Usually `ssh` (sometimes `sshd`) | Usually `sshd` | Usually `sshd` |
| **Auth Logs** | `/var/log/auth.log` or `journalctl` | `/var/log/secure` or `journalctl` | `journalctl` |

---

## Example Reports

Sanitized sample reports generated from fictional data (containing no real system logs or personal data) are available in [`examples/`](examples/):

- [`examples/sample_report.txt`](examples/sample_report.txt)
- [`examples/sample_report.json`](examples/sample_report.json)
- [`examples/sample_report.html`](examples/sample_report.html)

All user- and environment-derived fields in HTML reports are escaped with `html.escape(..., quote=True)`.

---

## Running Unit Tests

All tests use Python's built-in `unittest` module and mock system commands/files so they run safely anywhere without touching system state:

```bash
python3 -m unittest discover -s tests -v
```

---

## Project Structure

```text
linux-security-health-monitor/
├── .github/
│   └── workflows/
│       └── ci.yml
├── CONTRIBUTING.md
├── SECURITY.md
├── install.sh
├── uninstall.sh
├── install.ps1
├── uninstall.ps1
├── deploy/
│   └── lshm-server.service
├── LICENSE
├── pyproject.toml
├── README.md
├── examples/
│   ├── sample_report.html
│   ├── sample_report.json
│   └── sample_report.txt
├── linux_security_monitor/
│   ├── __init__.py
│   ├── __main__.py
│   ├── anonymize.py
│   ├── cli.py
│   ├── doctor.py
│   ├── integrity.py
│   ├── interactive.py
│   ├── models.py
│   ├── report.py
│   ├── server.py
│   ├── system.py
│   └── checks/
│       ├── __init__.py
│       ├── admins.py
│       ├── disk.py
│       ├── firewall.py
│       ├── logins.py
│       ├── mac.py
│       ├── path_hygiene.py
│       ├── permissions.py
│       ├── ports.py
│       ├── services.py
│       ├── ssh.py
│       ├── ssh_config.py
│       ├── sudo_policy.py
│       ├── sysctl_hardening.py
│       └── updates.py
└── tests/
    ├── __init__.py
    ├── test_admins.py
    ├── test_audit_checks.py
    ├── test_disk.py
    ├── test_firewall.py
    ├── test_integrity.py
    ├── test_interactive_and_installer.py
    ├── test_logins.py
    ├── test_report_and_cli.py
    ├── test_server_and_anonymize.py
    ├── test_ssh.py
    ├── test_system.py
    └── test_updates.py
```

---

## License

Licensed under the [MIT License](LICENSE).
