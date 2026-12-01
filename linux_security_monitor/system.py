"""Helpers for running read-only commands and learning about the system.

Only commands that inspect the machine are used. Every subprocess call takes an
argument list (never ``shell=True``), has a timeout, and captures its output.
Missing commands and permission problems are returned as data instead of
raising exceptions.
"""

from __future__ import annotations

import os
import platform
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

# Commands in these directories are commonly needed for system inspection but
# are not always on a regular user's PATH (for example /usr/sbin/sshd or ufw).
EXTRA_PATH_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
COMMAND_TIMEOUT = 5
MAX_OUTPUT_CHARS = 200_000
MAX_CONFIG_BYTES = 128_000


@dataclass(frozen=True)
class Distribution:
    """What we could learn from /etc/os-release."""

    id: str
    name: str
    version: str
    pretty_name: str
    id_like: tuple[str, ...] = ()
    error: str | None = None

    @property
    def family(self) -> str:
        """A broad package-management family, used to choose check logic."""
        ids = {self.id.lower(), *(item.lower() for item in self.id_like)}
        if "debian" in ids or "ubuntu" in ids:
            return "debian"
        if "fedora" in ids or "rhel" in ids or "centos" in ids:
            return "fedora"
        if "arch" in ids:
            return "arch"
        if "suse" in ids or "opensuse" in ids:
            return "suse"
        return "unknown"

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "pretty_name": self.pretty_name,
            "id_like": list(self.id_like),
            "family": self.family,
            "detection_error": self.error,
        }


@dataclass
class CommandResult:
    """The outcome of a read-only subprocess call."""

    args: tuple[str, ...]
    found: bool
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.found and self.error is None and self.returncode == 0

    @property
    def output(self) -> str:
        """stdout plus stderr, useful for commands that report state there."""
        parts = [part.strip() for part in (self.stdout, self.stderr) if part.strip()]
        return "\n".join(parts)


def _unquote(value: str) -> str:
    """Remove the shell-style quoting used in os-release values."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        try:
            parsed = shlex.split(value)
        except ValueError:
            return value[1:-1]
        if len(parsed) == 1:
            return parsed[0]
    return value


def parse_os_release(text: str) -> dict[str, str]:
    """Parse the KEY=VALUE format of /etc/os-release."""
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = _unquote(value)
    return values


def current_uid() -> int | None:
    """Return the effective user ID on POSIX systems, or None on Windows."""
    getter = getattr(os, "geteuid", None)
    return getter() if callable(getter) else None


def is_root() -> bool:
    """Return True when running as POSIX root (UID 0)."""
    return current_uid() == 0


def detect_distribution(os_release: Path | str = "/etc/os-release") -> Distribution:
    """Read distribution identity from os-release, falling back gracefully."""
    if os_release == "/etc/os-release" and platform.system() != "Linux":
        sys_name = platform.system() or "Unknown OS"
        return Distribution(
            id=sys_name.lower(),
            name=sys_name,
            version=platform.release(),
            pretty_name=platform.platform(),
        )
    path = Path(os_release)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return Distribution(
            id="unknown",
            name=platform.system() or "Unknown Linux",
            version="",
            pretty_name=platform.system() or "Unknown Linux",
            error=f"Could not read {path}: {exc.strerror or exc}",
        )

    values = parse_os_release(text)
    if not values:
        return Distribution(
            id="unknown",
            name=platform.system() or "Unknown Linux",
            version="",
            pretty_name=platform.system() or "Unknown Linux",
            error=f"No usable KEY=VALUE lines found in {path}",
        )

    name = values.get("NAME", "Unknown Linux")
    version = values.get("VERSION_ID", values.get("VERSION", ""))
    pretty_name = values.get("PRETTY_NAME", name)
    id_like = tuple(
        item for item in values.get("ID_LIKE", "").replace(",", " ").split() if item
    )
    return Distribution(
        id=values.get("ID", "unknown").lower(),
        name=name,
        version=version,
        pretty_name=pretty_name,
        id_like=id_like,
    )


def _search_path() -> str:
    """Include common administrative binary directories in lookups."""
    current = os.environ.get("PATH", "")
    parts = [part for part in current.split(os.pathsep) if part]
    for directory in EXTRA_PATH_DIRS:
        if directory not in parts:
            parts.append(directory)
    return os.pathsep.join(parts)


def find_command(name: str) -> str | None:
    """Return the full path of a command, or None when it is not installed."""
    if not name or "/" in name:
        return None
    return shutil.which(name, path=_search_path())


def run_command(args: Sequence[str], timeout: float = COMMAND_TIMEOUT) -> CommandResult:
    """Run a read-only command safely and return its output.

    The command is never passed through a shell, and no environment variable
    from a report can change the command being run. Output is capped so a very
    chatty tool cannot use unlimited memory.
    """
    argv = tuple(str(item) for item in args)
    if not argv:
        return CommandResult(args=argv, found=False, error="No command was given")

    command_path: str | None
    if os.path.isabs(argv[0]):
        command_path = argv[0] if os.path.isfile(argv[0]) else None
    else:
        command_path = find_command(argv[0])

    if command_path is None:
        return CommandResult(
            args=argv, found=False, error=f"Command not found: {argv[0]}"
        )

    # Override only presentation-related variables. The rest of the environment
    # (PATH, locale configuration) is preserved.
    env = os.environ.copy()
    env["SYSTEMD_PAGER"] = "cat"
    env["PAGER"] = "cat"
    env["LC_ALL"] = "C"
    env["LANG"] = "C"

    try:
        completed = subprocess.run(
            [command_path, *argv[1:]],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            args=argv,
            found=True,
            error=f"Command timed out after {timeout:g} seconds",
        )
    except PermissionError:
        return CommandResult(
            args=argv, found=True, error="Permission denied while running command"
        )
    except FileNotFoundError:
        return CommandResult(
            args=argv, found=False, error=f"Command not found: {argv[0]}"
        )
    except OSError as exc:
        return CommandResult(
            args=argv,
            found=True,
            error=f"Could not run command: {exc.strerror or exc}",
        )

    return CommandResult(
        args=argv,
        found=True,
        returncode=completed.returncode,
        stdout=(completed.stdout or "")[:MAX_OUTPUT_CHARS],
        stderr=(completed.stderr or "")[:MAX_OUTPUT_CHARS],
    )


def read_small_text(
    path: Path | str, max_bytes: int = MAX_CONFIG_BYTES
) -> tuple[str | None, str | None]:
    """Read a small, specific file and return ``(text, error)``.

    This helper is only used for the few configuration files named by the
    automatic-update check. File contents beyond the byte cap are ignored.
    """
    file_path = Path(path)
    try:
        with file_path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except PermissionError:
        return None, "Permission denied"
    except FileNotFoundError:
        return None, "File not found"
    except OSError as exc:
        return None, exc.strerror or str(exc)
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    return raw.decode("utf-8", errors="replace"), None


@dataclass(frozen=True)
class UnitState:
    """What systemd reports about one unit."""

    active: str
    enabled: str
    error: str | None = None


def is_systemd_unavailable_output(text: str) -> bool:
    """Return True when systemctl output shows systemd is not running."""
    lowered = text.lower()
    return (
        "system has not been booted with systemd" in lowered
        or "failed to connect to system scope bus" in lowered
        or "failed to connect to bus" in lowered
    )


def query_systemd_unit(
    unit: str, runner=run_command
) -> UnitState:
    """Ask systemd for a unit's active and enabled state.

    ``systemctl is-active`` and ``is-enabled`` are read-only commands. They do
    not start, stop, enable, or reload anything.
    """
    active_result = runner(["systemctl", "is-active", unit])
    enabled_result = runner(["systemctl", "is-enabled", unit])

    def first_word(result: CommandResult, fallback: str) -> str:
        if result.output:
            return result.output.splitlines()[0].strip().lower()
        return fallback

    if not active_result.found or not enabled_result.found:
        return UnitState(
            active="unknown",
            enabled="unknown",
            error="systemctl is not available",
        )

    if (
        (active_result.returncode != 0 and is_systemd_unavailable_output(active_result.output))
        or (enabled_result.returncode != 0 and is_systemd_unavailable_output(enabled_result.output))
    ):
        return UnitState(
            active="unknown",
            enabled="unknown",
            error="systemd is not running as the init system",
        )

    errors: list[str] = []
    if active_result.error:
        errors.append(active_result.error)
    if enabled_result.error:
        errors.append(enabled_result.error)

    return UnitState(
        active=first_word(active_result, "unknown"),
        enabled=first_word(enabled_result, "unknown"),
        error="; ".join(errors) if errors else None,
    )


_SAFE_DROPIN_NAME = None


def _is_safe_sudoers_dropin(path_str: str) -> bool:
    if not path_str.startswith("/etc/sudoers.d/"):
        return False
    name = path_str[len("/etc/sudoers.d/") :]
    return bool(name) and "/" not in name and name not in {".", ".."}


def is_sudo_allowed_command(args: Sequence[str]) -> bool:
    """Allowlist strictly read-only inspection commands for optional --use-sudo."""
    argv = tuple(str(item) for item in args)
    if not argv:
        return False

    exact_commands = {
        ("ufw", "status"),
        ("ufw", "status", "verbose"),
        ("firewall-cmd", "--state"),
        ("nft", "list", "ruleset"),
        ("ss", "-tuln"),
        ("ss", "-tulnp"),
        ("sshd", "-T"),
        ("aa-status",),
        ("aa-status", "--enabled"),
        ("getenforce",),
        ("pgrep", "-x", "sshd"),
        ("ls", "-1", "/etc/sudoers.d"),
        ("cat", "/etc/sudoers"),
        ("cat", "/etc/ssh/sshd_config"),
    }
    if argv in exact_commands:
        return True
    if len(argv) == 2 and argv[0] == "cat" and _is_safe_sudoers_dropin(argv[1]):
        return True
    if len(argv) == 3 and argv[0] == "systemctl" and argv[1] in {"is-active", "is-enabled"}:
        return True
    if argv[:2] == ("systemctl", "--failed"):
        return True
    if argv[0] == "journalctl":
        return True
    if (
        len(argv) == 4
        and argv[0] == "tail"
        and argv[1] == "-c"
        and argv[2].isdigit()
        and argv[3] in {"/var/log/auth.log", "/var/log/secure"}
    ):
        return True
    return False


def authenticate_sudo(timeout: float = 60.0) -> tuple[bool, str | None]:
    """Ask the OS ``sudo`` tool to validate credentials on the user's terminal.

    Python never reads, handles, or stores the user's password.
    """
    if is_root():
        return True, None
    sudo_path = find_command("sudo")
    if sudo_path is None:
        return False, "sudo command was not found on PATH."
    try:
        completed = subprocess.run([sudo_path, "-v"], check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "sudo authentication timed out."
    except OSError as exc:
        return False, f"Could not invoke sudo: {exc.strerror or exc}"
    if completed.returncode != 0:
        return False, "sudo authentication failed or was cancelled."
    return True, None


def make_sudo_runner():
    """Return a runner that uses ``sudo -n`` for allowlisted read-only commands."""

    def sudo_runner(args: Sequence[str], timeout: float = COMMAND_TIMEOUT) -> CommandResult:
        argv = tuple(str(item) for item in args)
        if not argv:
            return CommandResult(args=argv, found=False, error="No command was given")

        target_path = (
            argv[0]
            if (os.path.isabs(argv[0]) and os.path.isfile(argv[0]))
            else find_command(argv[0])
        )
        if target_path is None:
            return CommandResult(
                args=argv, found=False, error=f"Command not found: {argv[0]}"
            )

        if is_root() or not is_sudo_allowed_command(argv):
            return run_command(argv, timeout=timeout)

        sudo_path = find_command("sudo")
        if sudo_path is None:
            return run_command(argv, timeout=timeout)

        env = os.environ.copy()
        env["SYSTEMD_PAGER"] = "cat"
        env["PAGER"] = "cat"
        env["LC_ALL"] = "C"
        env["LANG"] = "C"

        try:
            completed = subprocess.run(
                [sudo_path, "-n", target_path, *argv[1:]],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                args=argv,
                found=True,
                error=f"Command timed out after {timeout:g} seconds",
            )
        except OSError as exc:
            return CommandResult(
                args=argv,
                found=True,
                error=f"Could not run sudo command: {exc.strerror or exc}",
            )

        return CommandResult(
            args=argv,
            found=True,
            returncode=completed.returncode,
            stdout=(completed.stdout or "")[:MAX_OUTPUT_CHARS],
            stderr=(completed.stderr or "")[:MAX_OUTPUT_CHARS],
        )

    return sudo_runner
