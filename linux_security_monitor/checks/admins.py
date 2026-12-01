"""Administrator-account discovery using local group membership only.

The check reads ``/etc/group`` and ``/etc/passwd``. It deliberately never
opens ``/etc/shadow`` and never reports password hashes, home directories, or
other personal account fields.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import read_small_text

GROUP_FILE = Path("/etc/group")
PASSWD_FILE = Path("/etc/passwd")
ADMIN_GROUPS = ("sudo", "wheel")
_ACCOUNT_FILE_LIMIT = 1_000_000


@dataclass(frozen=True)
class GroupEntry:
    name: str
    gid: int
    members: tuple[str, ...]


@dataclass(frozen=True)
class UserEntry:
    username: str
    uid: int
    gid: int


def parse_group_file(text: str) -> list[GroupEntry]:
    """Parse only name, gid, and member-list fields from /etc/group."""
    groups: list[GroupEntry] = []
    for line in text.splitlines():
        fields = line.strip().split(":")
        if len(fields) < 4:
            continue
        try:
            gid = int(fields[2])
        except ValueError:
            continue
        members = tuple(
            member.strip() for member in fields[3].split(",") if member.strip()
        )
        groups.append(GroupEntry(name=fields[0], gid=gid, members=members))
    return groups


def parse_passwd_file(text: str) -> list[UserEntry]:
    """Parse only username, UID, and primary GID from /etc/passwd.

    Fields after the GID (GECOS, home directory, shell, and password marker)
    are intentionally ignored.
    """
    users: list[UserEntry] = []
    for line in text.splitlines():
        fields = line.strip().split(":")
        if len(fields) < 4:
            continue
        try:
            uid = int(fields[2])
            gid = int(fields[3])
        except ValueError:
            continue
        users.append(UserEntry(username=fields[0], uid=uid, gid=gid))
    return users


def collect_admin_accounts(
    groups: list[GroupEntry],
    users: list[UserEntry],
    group_names: tuple[str, ...] = ADMIN_GROUPS,
) -> tuple[list[str], dict[str, int]]:
    """Return usernames with an administrative indicator and per-group counts.

    Both supplementary group members and users whose primary GID matches an
    administrative group are included. UID 0 accounts are always included.
    """
    admin_names: set[str] = set()
    group_counts: dict[str, int] = {}

    for group in groups:
        if group.name not in group_names:
            continue
        members = set(group.members)
        # Membership through the primary GID is easy to miss in /etc/group.
        members.update(user.username for user in users if user.gid == group.gid)
        group_counts[group.name] = len(members)
        admin_names.update(members)

    admin_names.update(user.username for user in users if user.uid == 0)
    return sorted(admin_names), group_counts


def check_admins(
    group_path: Path = GROUP_FILE,
    passwd_path: Path = PASSWD_FILE,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
) -> CheckResult:
    """Identify local accounts that belong to administrative groups."""
    group_text, group_error = reader(group_path)
    passwd_text, passwd_error = reader(passwd_path)

    limitations = [
        "Group membership is an indicator, not proof of effective "
        "administrative access. sudoers rules, polkit, doas, direct UID 0 "
        "accounts, and central directory policies can change the real result.",
        "Only local /etc/group and /etc/passwd were read. Password hashes "
        "(/etc/shadow) and personal fields were never opened or reported.",
        "Membership supplied by LDAP, SSSD, or other network account services "
        "is not visible in these local files and may add administrators.",
    ]

    if group_text is None or passwd_text is None:
        missing = []
        if group_text is None:
            missing.append(f"{group_path}: {group_error or 'unreadable'}")
        if passwd_text is None:
            missing.append(f"{passwd_path}: {passwd_error or 'unreadable'}")
        return CheckResult(
            name="Administrator accounts",
            status=Status.UNKNOWN,
            finding="Local account group information could not be read.",
            explanation=(
                "The check needs the local group and account databases to "
                "identify administrators. It does not use sudo or attempt to "
                "read protected files."
            ),
            limitations=[*missing, *limitations],
            details={"groups_checked": list(ADMIN_GROUPS)},
        )

    groups = parse_group_file(group_text)
    users = parse_passwd_file(passwd_text)
    present_admin_groups = [group.name for group in groups if group.name in ADMIN_GROUPS]

    if not present_admin_groups:
        return CheckResult(
            name="Administrator accounts",
            status=Status.UNKNOWN,
            finding="Neither a sudo nor a wheel group was found locally.",
            explanation=(
                "This distribution may use a different administrative group, "
                "central directory, or policy tool. The account information "
                "was readable, but this check cannot identify the right group "
                "with confidence."
            ),
            limitations=[
                "Checked local groups: sudo, wheel. Other group names were not "
                "assumed to grant administrative access.",
                *limitations,
            ],
            details={"groups_checked": list(ADMIN_GROUPS)},
        )

    admins, group_counts = collect_admin_accounts(groups, users)
    if admins:
        shown = ", ".join(admins)
        finding = (
            f"{len(admins)} account{'s' if len(admins) != 1 else ''} "
            f"with a local administrative indicator: {shown}."
        )
        explanation = (
            "These accounts are in the sudo or wheel group, or have UID 0. "
            "Membership suggests they can gain administrative access, but the "
            "effective policy depends on sudoers/polkit configuration and "
            "central identity services."
        )
        status = Status.OK
    else:
        finding = "No local account with a sudo/wheel membership or UID 0 was found."
        explanation = (
            "The administrative groups exist but contain no local members. "
            "This may be intentional, or administration may be managed "
            "centrally. Verify that at least one intended administrator can "
            "still manage the computer."
        )
        status = Status.UNKNOWN

    return CheckResult(
        name="Administrator accounts",
        status=status,
        finding=finding,
        explanation=explanation,
        limitations=limitations,
        details={
            "groups_checked": list(ADMIN_GROUPS),
            "groups_present": present_admin_groups,
            "group_member_counts": group_counts,
            "admin_accounts": admins,
        },
    )
