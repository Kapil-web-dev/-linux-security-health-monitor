"""Disk-space check using Python's standard library.

No external ``df`` command is needed. We read the kernel's mount table from
``/proc/self/mounts`` and ask Python for usage figures with
``shutil.disk_usage``.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from ..models import CheckResult, CheckSettings, Status

# Local, persistent filesystem types that are useful for a disk-space check.
ALLOWED_FS_TYPES = frozenset(
    {
        "ext2",
        "ext3",
        "ext4",
        "xfs",
        "btrfs",
        "zfs",
        "f2fs",
        "vfat",
        "msdos",
        "exfat",
        "ntfs",
        "ntfs3",
        "fuseblk",
        "hfsplus",
        "jfs",
        "reiserfs",
        "bcachefs",
        "ufs",
    }
)

# Virtual, temporary, container, and snapshot filesystems: not useful here.
IGNORED_PREFIXES = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/snap",
    "/tmp",
    "/var/tmp",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/snapd/snap",
    "/var/lib/lxcfs",
)

_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")


def _unescape_mount_field(value: str) -> str:
    """Decode the octal escapes used in /proc/self/mounts.

    For example, a space is written as ``\\040``.
    """
    return _OCTAL_ESCAPE.sub(lambda match: chr(int(match.group(1), 8)), value)


@dataclass(frozen=True)
class MountInfo:
    device: str
    mountpoint: str
    fstype: str


def parse_mounts(text: str) -> list[MountInfo]:
    """Parse the six-column format of /proc/self/mounts.

    Malformed lines are ignored rather than crashing the program.
    """
    mounts: list[MountInfo] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        device, mountpoint, fstype = fields[:3]
        mounts.append(
            MountInfo(
                device=_unescape_mount_field(device),
                mountpoint=_unescape_mount_field(mountpoint),
                fstype=fstype,
            )
        )
    return mounts


def _is_ignored_mount(mountpoint: str) -> bool:
    for prefix in IGNORED_PREFIXES:
        if mountpoint == prefix or mountpoint.startswith(prefix + "/"):
            return True
    return False


def select_relevant_mounts(mounts: Iterable[MountInfo]) -> list[MountInfo]:
    """Keep local persistent filesystems and remove duplicate devices.

    Mounts are usually listed in mount order, so the first entry for a device
    (often ``/``) wins. This avoids reporting the same disk twice through bind
    mounts.
    """
    selected: list[MountInfo] = []
    seen_devices: set[str] = set()
    seen_mountpoints: set[str] = set()
    for mount in mounts:
        if mount.fstype not in ALLOWED_FS_TYPES:
            continue
        if _is_ignored_mount(mount.mountpoint):
            continue
        if mount.device in seen_devices or mount.mountpoint in seen_mountpoints:
            continue
        seen_devices.add(mount.device)
        seen_mountpoints.add(mount.mountpoint)
        selected.append(mount)
    return selected


def _format_percent(value: float) -> str:
    return f"{value:.1f}%"


def _format_mount_summary(items: list[dict[str, object]], limit: int = 4) -> str:
    parts = [
        f"{item['mountpoint']} ({_format_percent(float(item['free_percent']))} free, "
        f"{_format_percent(float(item['used_percent']))} used)"
        for item in items[:limit]
    ]
    summary = ", ".join(parts)
    if len(items) > limit:
        summary += f", and {len(items) - limit} more"
    return summary


def _windows_mounts() -> list[MountInfo]:
    listdrives = getattr(os, "listdrives", None)
    drives = listdrives() if callable(listdrives) else [
        f"{letter}:\\" for letter in string.ascii_uppercase if os.path.exists(f"{letter}:\\")
    ]
    return [MountInfo(device=d, mountpoint=d, fstype="windows") for d in drives]


def check_disk(
    settings: CheckSettings,
    mounts_path: Path | str = "/proc/self/mounts",
    usage_func: Callable[[str], object] = shutil.disk_usage,
) -> CheckResult:
    """Report free space on relevant local filesystems.

    ``usage_func`` is injectable so the unit tests can avoid depending on the
    machine running the tests.
    """
    threshold = settings.min_free_percent
    limitations: list[str] = [
        "Only local, persistent filesystem types are included. Network, "
        "virtual, temporary, container, snapshot, and duplicate mounts are "
        "skipped.",
        "Free space is calculated as free bytes divided by total bytes. "
        "Reserved filesystem blocks can make a non-root user see less usable "
        "space than this percentage suggests.",
    ]

    if mounts_path == "/proc/self/mounts" and platform.system() == "Windows":
        candidates = _windows_mounts()
    else:
        try:
            mount_text = Path(mounts_path).read_text(
                encoding="utf-8", errors="replace"
            )
        except OSError as exc:
            return CheckResult(
                name="Disk space",
                status=Status.UNKNOWN,
                finding="Unable to read the system mount table.",
                explanation="Disk usage cannot be checked without a list of mounted filesystems.",
                limitations=[f"Could not read {mounts_path}: {exc.strerror or exc}"],
            )
        candidates = select_relevant_mounts(parse_mounts(mount_text))
    filesystems: list[dict[str, object]] = []
    seen_device_numbers: set[int] = set()
    skipped: list[str] = []

    for mount in candidates:
        try:
            device_number = os.stat(mount.mountpoint).st_dev
        except OSError as exc:
            skipped.append(
                f"Could not inspect {mount.mountpoint}: {exc.strerror or exc}"
            )
            continue

        # Bind mounts and multiple paths for the same filesystem would show the
        # same numbers again, so keep only the first path for each device.
        if device_number in seen_device_numbers:
            continue
        seen_device_numbers.add(device_number)

        try:
            usage = usage_func(mount.mountpoint)
        except OSError as exc:
            skipped.append(
                f"Could not read free space for {mount.mountpoint}: "
                f"{exc.strerror or exc}"
            )
            continue

        total = int(getattr(usage, "total"))
        used = int(getattr(usage, "used"))
        free = int(getattr(usage, "free"))
        if total <= 0:
            skipped.append(f"Ignored {mount.mountpoint} because it reports zero size.")
            continue

        free_percent = (free / total) * 100
        used_percent = (used / total) * 100
        filesystems.append(
            {
                "mountpoint": mount.mountpoint,
                "device": mount.device,
                "filesystem_type": mount.fstype,
                "total_bytes": total,
                "used_bytes": used,
                "free_bytes": free,
                "free_percent": round(free_percent, 2),
                "used_percent": round(used_percent, 2),
                "low_free": free_percent < threshold,
            }
        )

    if skipped:
        limitations.extend(skipped)

    if not filesystems:
        return CheckResult(
            name="Disk space",
            status=Status.UNKNOWN,
            finding="No relevant local filesystems could be measured.",
            explanation=(
                "The mount table did not contain a readable local filesystem "
                "of a recognised type, or access to it was denied."
            ),
            limitations=limitations,
            details={"threshold_percent": threshold, "filesystems": []},
        )

    low = [item for item in filesystems if item["low_free"]]
    if low:
        names = _format_mount_summary(low)
        finding = (
            f"{len(low)} of {len(filesystems)} checked filesystem"
            f"{'s' if len(filesystems) != 1 else ''} below the "
            f"{_format_percent(threshold)} free-space threshold: {names}."
        )
        status = Status.ATTENTION
        explanation = (
            "Low disk space can prevent updates, logging, and normal services "
            "from working. Freeing space or adding storage is usually the "
            "appropriate next step. This is a capacity warning, not a security "
            "vulnerability."
        )
    else:
        count = len(filesystems)
        summary = _format_mount_summary(filesystems)
        if count == 1:
            finding = (
                f"1 checked filesystem has at least {_format_percent(threshold)} "
                f"free space: {summary}."
            )
        else:
            finding = (
                f"All {count} checked filesystems have at least "
                f"{_format_percent(threshold)} free space: {summary}."
            )
        status = Status.OK
        explanation = (
            "Free space is available above the configured threshold. This "
            "reduces the chance that updates or logs fail because the disk is "
            "full."
        )

    details = {
        "threshold_percent": threshold,
        "filesystems": filesystems,
        "skipped_count": len(skipped),
    }
    return CheckResult(
        name="Disk space",
        status=status,
        finding=finding,
        explanation=explanation,
        limitations=limitations,
        details=details,
    )
