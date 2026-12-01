"""Explicit file-integrity baselines and comparisons.

A baseline is only ever created when the user runs the ``integrity baseline``
command. Baselines are written with mode 0600, existing files are protected
unless ``--overwrite`` is given, and symbolic links are never followed.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from . import TOOL_NAME, __version__

BASELINE_KIND = "linux-security-monitor-integrity-baseline"
ALGORITHM = "sha256"
CHUNK_SIZE = 1024 * 1024


class IntegrityError(Exception):
    """A baseline or selected path cannot be used safely."""


class BaselineExistsError(IntegrityError):
    """The destination already exists and --overwrite was not supplied."""


@dataclass
class FileRecord:
    sha256: str
    size: int
    mtime_ns: int

    def to_dict(self) -> dict[str, object]:
        return {
            "sha256": self.sha256,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
        }


@dataclass
class RootScan:
    path: str
    files: dict[str, FileRecord] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "files": {rel: record.to_dict() for rel, record in sorted(self.files.items())},
            "skipped": dict(sorted(self.skipped.items())),
        }


@dataclass
class ScanResult:
    roots: list[RootScan]

    @property
    def file_count(self) -> int:
        return sum(len(root.files) for root in self.roots)

    @property
    def skipped_count(self) -> int:
        return sum(len(root.skipped) for root in self.roots)


@dataclass
class Comparison:
    roots: dict[str, dict[str, list[str]]]
    skipped_now: dict[str, dict[str, str]]
    skipped_before: dict[str, dict[str, str]]
    baseline_created: str
    baseline_note: str | None = None

    @property
    def added_count(self) -> int:
        return sum(len(value["added"]) for value in self.roots.values())

    @property
    def removed_count(self) -> int:
        return sum(len(value["removed"]) for value in self.roots.values())

    @property
    def changed_count(self) -> int:
        return sum(len(value["changed"]) for value in self.roots.values())

    @property
    def difference_count(self) -> int:
        return self.added_count + self.removed_count + self.changed_count

    @property
    def has_comparison_gaps(self) -> bool:
        return any(self.skipped_now.values())


def _normalize_root(path: str | Path) -> str:
    expanded = os.path.expanduser(str(path))
    absolute = os.path.abspath(expanded)
    return os.path.normpath(absolute)


def _validate_roots(paths: Iterable[str | Path]) -> list[str]:
    normalized: list[str] = []
    for raw_path in paths:
        root = _normalize_root(raw_path)
        if root in normalized:
            continue
        if os.path.islink(root):
            raise IntegrityError(
                f"Refusing to follow a symbolic link selected as a root: {root}"
            )
        if not os.path.isdir(root):
            raise IntegrityError(f"Selected path is not a directory: {root}")
        normalized.append(root)
    if not normalized:
        raise IntegrityError("At least one --path directory is required.")

    # Nested roots would make the same file appear twice. Ask the user to pick
    # one parent directory instead of silently de-duplicating.
    for index, first in enumerate(normalized):
        for second in normalized[index + 1 :]:
            try:
                common = os.path.commonpath([first, second])
            except ValueError:
                continue
            if common in {first, second}:
                raise IntegrityError(
                    "Selected directories must not overlap. "
                    f"Choose either {first} or {second}, not both."
                )
    return normalized


def _hash_file(path: str) -> tuple[FileRecord | None, str | None]:
    """Hash a regular file, retrying once if it changes while being read.

    ``O_NOFOLLOW`` makes the open itself refuse a symbolic link, closing the
    small race between the walker's link check and opening the file.
    """
    for _attempt in range(2):
        descriptor: int | None = None
        try:
            descriptor = os.open(
                path,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                return None, "not a regular file"

            digest = hashlib.sha256()
            while True:
                chunk = os.read(descriptor, CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
            after = os.fstat(descriptor)
        except PermissionError:
            return None, "permission denied"
        except FileNotFoundError:
            return None, "file disappeared during scan"
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, "symbolic link (not followed)"
            return None, exc.strerror or "could not read file"
        finally:
            if descriptor is not None:
                os.close(descriptor)

        if (
            before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns
        ):
            return (
                FileRecord(
                    sha256=digest.hexdigest(),
                    size=after.st_size,
                    mtime_ns=after.st_mtime_ns,
                ),
                None,
            )
        # The file changed while hashing. Try once more, then skip it rather
        # than recording a hash that may not match the file on disk.
    return None, "changed while being read (skipped)"


def scan_paths(
    paths: Iterable[str | Path],
    ignore_paths: Iterable[str | Path] = (),
) -> ScanResult:
    """Hash regular files under the selected directories without following links."""
    roots = _validate_roots(paths)
    ignored = {_normalize_root(path) for path in ignore_paths}
    scans: list[RootScan] = []

    for root in roots:
        root_scan = RootScan(path=root)

        def on_walk_error(error: OSError, current_root: str = root) -> None:
            filename = getattr(error, "filename", None)
            try:
                relative = os.path.relpath(filename, current_root) if filename else "."
            except (TypeError, ValueError):
                relative = "."
            root_scan.skipped[relative.replace(os.sep, "/")] = (
                f"directory could not be read: {error.strerror or 'permission denied'}"
            )

        for current_dir, dirnames, filenames in os.walk(
            root, topdown=True, followlinks=False, onerror=on_walk_error
        ):
            dirnames.sort()
            filenames.sort()

            kept_dirs: list[str] = []
            for directory in dirnames:
                full_dir = os.path.join(current_dir, directory)
                relative = os.path.relpath(full_dir, root).replace(os.sep, "/")
                if os.path.islink(full_dir):
                    root_scan.skipped[relative] = "symbolic link (not followed)"
                    continue
                kept_dirs.append(directory)
            dirnames[:] = kept_dirs

            for filename in filenames:
                full_path = os.path.join(current_dir, filename)
                relative = os.path.relpath(full_path, root).replace(os.sep, "/")
                if os.path.islink(full_path):
                    root_scan.skipped[relative] = "symbolic link (not followed)"
                    continue
                if os.path.abspath(full_path) in ignored:
                    continue
                record, error = _hash_file(full_path)
                if record is None:
                    root_scan.skipped[relative] = error or "could not read file"
                else:
                    root_scan.files[relative] = record

        scans.append(root_scan)

    return ScanResult(roots=scans)


def build_baseline(
    scan: ScanResult, created_at: datetime | None = None
) -> dict[str, object]:
    """Build the JSON-serializable baseline document."""
    created = (created_at or datetime.now().astimezone()).astimezone()
    return {
        "kind": BASELINE_KIND,
        "tool": TOOL_NAME,
        "tool_version": __version__,
        "algorithm": ALGORITHM,
        "created_at": created.isoformat(timespec="seconds"),
        "notes": [
            "A SHA-256 baseline records file contents at one point in time.",
            "It is only trustworthy if this baseline file is protected from "
            "unauthorised changes. Anyone who can edit the baseline can make a "
            "later comparison misleading.",
            "Only regular file contents are compared. Permissions, ownership, "
            "extended attributes, and empty directories are not recorded.",
            "Symbolic links are not followed.",
        ],
        "roots": [root.to_dict() for root in scan.roots],
    }


def write_baseline(
    baseline: dict[str, object],
    destination: str | Path,
    overwrite: bool = False,
) -> Path:
    """Write a baseline safely, refusing accidental replacement by default."""
    path = Path(os.path.expanduser(str(destination)))
    path = Path(os.path.abspath(path))

    if not path.parent.is_dir():
        raise IntegrityError(f"Destination directory does not exist: {path.parent}")
    if path.is_symlink():
        raise IntegrityError(
            f"Refusing to write a baseline through a symbolic link: {path}"
        )
    if path.exists() and not path.is_file():
        raise IntegrityError(f"Baseline destination is not a regular file: {path}")
    if path.exists() and not overwrite:
        raise BaselineExistsError(
            f"Baseline already exists: {path}. Use --overwrite only if you "
            "intend to replace it."
        )

    payload = json.dumps(baseline, indent=2, ensure_ascii=False) + "\n"
    if path.exists():
        # Atomic replacement of an existing regular file.
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                if hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), 0o600)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
        except OSError as exc:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise IntegrityError(f"Could not write baseline: {exc.strerror or exc}") from exc
    else:
        try:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except FileExistsError as exc:
            raise BaselineExistsError(
                f"Baseline appeared while writing and was not replaced: {path}"
            ) from exc
        except OSError as exc:
            raise IntegrityError(f"Could not write baseline: {exc.strerror or exc}") from exc

    return path


def load_baseline(path: str | Path) -> dict[str, object]:
    """Load and validate enough of a baseline to avoid misleading comparisons."""
    baseline_path = Path(os.path.expanduser(str(path)))
    baseline_path = Path(os.path.abspath(baseline_path))
    if baseline_path.is_symlink():
        raise IntegrityError(f"Refusing to read a symbolic-link baseline: {baseline_path}")
    try:
        text = baseline_path.read_text(encoding="utf-8", errors="replace")
        document = json.loads(text)
    except FileNotFoundError as exc:
        raise IntegrityError(f"Baseline not found: {baseline_path}") from exc
    except PermissionError as exc:
        raise IntegrityError(f"Permission denied reading baseline: {baseline_path}") from exc
    except OSError as exc:
        raise IntegrityError(
            f"Could not read baseline: {exc.strerror or exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise IntegrityError(f"Baseline is not valid JSON: {exc.msg}") from exc

    if not isinstance(document, dict):
        raise IntegrityError("Baseline file must contain a JSON object.")
    if document.get("kind") != BASELINE_KIND:
        raise IntegrityError("This file is not a Linux Security Health Monitor baseline.")
    if document.get("algorithm") != ALGORITHM:
        raise IntegrityError("Unsupported baseline hash algorithm.")
    roots = document.get("roots")
    if not isinstance(roots, list) or not roots:
        raise IntegrityError("Baseline does not contain any roots.")
    for root in roots:
        if not isinstance(root, dict) or not isinstance(root.get("path"), str):
            raise IntegrityError("Baseline contains an invalid root entry.")
        if not isinstance(root.get("files"), dict) or not isinstance(
            root.get("skipped", {}), dict
        ):
            raise IntegrityError("Baseline contains invalid file records.")
    return document


def compare_scan_to_baseline(
    scan: ScanResult, baseline: dict[str, object]
) -> Comparison:
    """Compare a fresh scan to a validated baseline document."""
    baseline_roots = {
        str(root["path"]): root for root in baseline["roots"]  # type: ignore[index]
    }
    current_roots = {root.path: root for root in scan.roots}
    if set(baseline_roots) != set(current_roots):
        raise IntegrityError(
            "The selected --path values do not match the baseline roots. "
            "Use the same directories that were used to create the baseline."
        )

    roots: dict[str, dict[str, list[str]]] = {}
    skipped_now: dict[str, dict[str, str]] = {}
    skipped_before: dict[str, dict[str, str]] = {}

    for root_path in current_roots:
        baseline_root = baseline_roots[root_path]
        baseline_files = baseline_root["files"]  # type: ignore[index]
        baseline_skipped = baseline_root.get("skipped", {})  # type: ignore[union-attr]
        current = current_roots[root_path]

        base_hashes = {
            relative: str(record["sha256"])
            for relative, record in baseline_files.items()
            if isinstance(record, dict) and isinstance(record.get("sha256"), str)
        }
        current_hashes = {
            relative: record.sha256 for relative, record in current.files.items()
        }
        known_before = set(base_hashes) | set(baseline_skipped)
        known_now = set(current_hashes) | set(current.skipped)

        added = sorted(set(current_hashes) - known_before)
        removed = sorted(set(base_hashes) - known_now)
        changed = sorted(
            relative
            for relative in set(base_hashes) & set(current_hashes)
            if base_hashes[relative] != current_hashes[relative]
        )
        roots[root_path] = {
            "added": added,
            "removed": removed,
            "changed": changed,
        }
        skipped_now[root_path] = dict(sorted(current.skipped.items()))
        skipped_before[root_path] = dict(sorted(baseline_skipped.items()))

    baseline_created = str(baseline.get("created_at", "unknown"))
    return Comparison(
        roots=roots,
        skipped_now=skipped_now,
        skipped_before=skipped_before,
        baseline_created=baseline_created,
    )


def compare_paths(
    paths: Iterable[str | Path],
    baseline_path: str | Path,
    ignore_paths: Iterable[str | Path] = (),
) -> Comparison:
    """Convenience function used by the CLI."""
    document = load_baseline(baseline_path)
    scan = scan_paths(paths, ignore_paths=ignore_paths)
    return compare_scan_to_baseline(scan, document)


def format_baseline_result(scan: ScanResult, baseline_path: Path) -> str:
    """Human-readable summary after creating a baseline."""
    lines = [
        "Integrity baseline created.",
        f"Baseline file: {baseline_path} (mode 600)",
        f"Directories: {len(scan.roots)}",
        f"Files hashed: {scan.file_count}",
        f"Files skipped: {scan.skipped_count}",
        "",
        "Keep the baseline somewhere protected. A baseline that can be edited "
        "by someone else is not a trustworthy reference.",
    ]
    if scan.skipped_count:
        lines.append("")
        lines.append("Skipped entries (symbolic links, unreadable files, or files "
                     "that changed while being read):")
        for root in scan.roots:
            for relative, reason in sorted(root.skipped.items()):
                lines.append(f"  - {root.path}: {relative} ({reason})")
    return "\n".join(lines)


def format_comparison(comparison: Comparison) -> str:
    """Human-readable comparison with no hashes or raw file contents."""
    total_differences = comparison.difference_count
    skipped_count = sum(len(value) for value in comparison.skipped_now.values())
    if total_differences:
        verdict = "CHANGES DETECTED"
    elif skipped_count:
        verdict = "NO CONTENT CHANGES, BUT SOME FILES COULD NOT BE CHECKED"
    else:
        verdict = "No content changes detected."

    lines = [
        "File integrity comparison",
        f"Baseline created: {comparison.baseline_created}",
        f"Result: {verdict}",
        f"Added: {comparison.added_count}  Removed: {comparison.removed_count}  "
        f"Changed: {comparison.changed_count}",
    ]

    for root, differences in comparison.roots.items():
        lines.append("")
        lines.append(root)
        for relative in differences["added"]:
            lines.append(f"  A  {relative}")
        for relative in differences["removed"]:
            lines.append(f"  R  {relative}")
        for relative in differences["changed"]:
            lines.append(f"  C  {relative}")
        if not any(differences.values()):
            lines.append("  (no added, removed, or changed files)")

        skipped = comparison.skipped_now.get(root, {})
        if skipped:
            lines.append("  Skipped now (not counted as added/removed):")
            for relative, reason in sorted(skipped.items()):
                lines.append(f"    ?  {relative} ({reason})")

    if skipped_count:
        lines.append("")
        lines.append(
            "Some paths could not be fully checked. Review the skipped entries; "
            "the comparison is incomplete."
        )
    lines.extend(
        [
            "",
            "Legend: A = added, R = removed, C = changed content, ? = skipped.",
            "A hash baseline is only trustworthy if the baseline file is "
            "protected. This tool does not sign baselines or detect an attacker "
            "who can edit both files and baseline.",
        ]
    )
    return "\n".join(lines)
