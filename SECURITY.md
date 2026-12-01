# Security Policy

## Scope & Safety Model

**Linux Security Health Monitor** (`lshm`) is a strictly **read-only** local auditing and file-integrity tool:

- Never modifies system files, firewall rules, services, or packages.
- Never runs `sudo` by default; optional `--use-sudo` delegates credential prompting to the OS `sudo` binary (`sudo -v`) and restricts `sudo -n` to a fixed allowlist of read-only inspection commands.
- Never reads `/etc/shadow` password hashes or private SSH keys.
- Never includes raw log lines, usernames, or IP addresses in failed-login summaries.
- Escapes all environment/user-derived strings with `html.escape(..., quote=True)` in HTML reports.

## Reporting a Vulnerability

If you discover a security bug (for example, HTML escaping bypass, symlink traversal in integrity/report writers, or command allowlist bypass in `--use-sudo`):

1. **Do not** open a public issue with exploit details against live users.
2. Report it privately via GitHub Security Advisories ("Report a vulnerability" in the repository **Security** tab) or contact the maintainer directly.
3. Include steps to reproduce and the affected file/version.
