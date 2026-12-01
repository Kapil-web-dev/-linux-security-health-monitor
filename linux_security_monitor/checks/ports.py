"""Local listening network port inspection (no remote scanning).

Uses ``ss -tuln`` when available, falling back to ``/proc/net/tcp``,
``/proc/net/tcp6``, ``/proc/net/udp``, and ``/proc/net/udp6`` via the Python
standard library. Never sends network packets or scans other machines.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..models import CheckResult, Status
from ..system import CommandResult, is_root, read_small_text, run_command

# Unencrypted or legacy protocols that generally deserve review if exposed.
RISKY_EXPOSED_PORTS: dict[int, str] = {
    21: "FTP (unencrypted)",
    23: "Telnet (unencrypted)",
    69: "TFTP (unencrypted)",
    111: "rpcbind",
    512: "rexec",
    513: "rlogin",
    514: "rsh",
    2049: "NFS",
    3389: "RDP",
    5900: "VNC (often unencrypted)",
    6379: "Redis",
    27017: "MongoDB",
}

_PROC_FILES = (
    ("tcp", Path("/proc/net/tcp")),
    ("tcp6", Path("/proc/net/tcp6")),
    ("udp", Path("/proc/net/udp")),
    ("udp6", Path("/proc/net/udp6")),
)

_SS_LINE = re.compile(
    r"^(?P<proto>tcp|udp)\s+(?P<state>\S+)\s+\S+\s+\S+\s+(?P<local>\S+)\s+\S+(?P<rest>.*)$"
)
_SS_PROC = re.compile(r'users:\(\("([^"]+)"')


@dataclass(frozen=True)
class ListeningSocket:
    protocol: str
    address: str
    port: int
    exposure: str  # "loopback" or "network"
    process: str | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "protocol": self.protocol,
            "address": self.address,
            "port": self.port,
            "exposure": self.exposure,
        }
        if self.process:
            data["process"] = self.process
        return data


def _classify_address(address: str) -> str:
    clean = address.strip("[]")
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    if clean in {"*", "0.0.0.0", "::"}:
        return "network"
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return "network"
    return "loopback" if ip_obj.is_loopback else "network"


def _split_host_port(endpoint: str) -> tuple[str, int] | None:
    if ":" not in endpoint:
        return None
    if endpoint.startswith("[") and "]:" in endpoint:
        host, _, port_str = endpoint[1:].rpartition("]:")
    else:
        host, _, port_str = endpoint.rpartition(":")
    try:
        port = int(port_str)
    except ValueError:
        return None
    return host, port


def parse_ss_output(text: str) -> list[ListeningSocket]:
    """Parse ``ss -tuln`` output into deduplicated listening sockets."""
    sockets: dict[tuple[str, str, int], ListeningSocket] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("netid"):
            continue
        match = _SS_LINE.match(line)
        if not match:
            continue
        proto = match.group("proto").lower()
        state = match.group("state").upper()
        if proto == "tcp" and state != "LISTEN":
            continue
        if proto == "udp" and state not in {"UNCONN", "LISTEN"}:
            continue
        parsed = _split_host_port(match.group("local"))
        if parsed is None:
            continue
        host, port = parsed
        rest = match.group("rest") or ""
        proc_match = _SS_PROC.search(rest)
        proc_name = proc_match.group(1) if proc_match else None
        key = (proto, host, port)
        sockets[key] = ListeningSocket(
            protocol=proto,
            address=host,
            port=port,
            exposure=_classify_address(host),
            process=proc_name,
        )
    return sorted(sockets.values(), key=lambda s: (s.exposure, s.port, s.protocol))


def _decode_proc_ip(hex_ip: str) -> str:
    if len(hex_ip) == 8:
        raw = bytes.fromhex(hex_ip)
        # Linux /proc/net/tcp stores IPv4 in host/little-endian 32-bit word on x86;
        # ipaddress with reversed word order handles standard little-endian x86/ARM.
        return str(ipaddress.IPv4Address(raw[::-1]))
    if len(hex_ip) == 32:
        raw = bytes.fromhex(hex_ip)
        words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
        return str(ipaddress.IPv6Address(b"".join(words)))
    return hex_ip


def parse_proc_net(proto: str, text: str) -> list[ListeningSocket]:
    """Parse /proc/net/tcp* or /proc/net/udp* entries for listening sockets."""
    sockets: list[ListeningSocket] = []
    base_proto = "tcp" if proto.startswith("tcp") else "udp"
    for raw_line in text.splitlines()[1:]:
        fields = raw_line.split()
        if len(fields) < 4:
            continue
        local_field, state = fields[1], fields[3]
        # 0A = TCP_LISTEN; 07 = TCP_CLOSE (used for unbound/listening UDP sockets)
        if base_proto == "tcp" and state != "0A":
            continue
        if base_proto == "udp" and state != "07":
            continue
        if ":" not in local_field:
            continue
        hex_ip, _, hex_port = local_field.partition(":")
        try:
            port = int(hex_port, 16)
            addr = _decode_proc_ip(hex_ip)
        except ValueError:
            continue
        sockets.append(
            ListeningSocket(
                protocol=base_proto,
                address=addr,
                port=port,
                exposure=_classify_address(addr),
            )
        )
    return sockets


def check_listening_ports(
    runner: Callable[..., CommandResult] | None = None,
    reader: Callable[[Path], tuple[str | None, str | None]] = read_small_text,
    privileged: bool = False,
) -> CheckResult:
    """Inspect local listening TCP/UDP ports without scanning any remote host."""
    runner = runner or run_command
    use_priv = privileged or is_root()
    limitations = [
        "This inspects local listening sockets on this host only; no network "
        "packets are sent and no remote computers are scanned.",
    ]
    if not use_priv:
        limitations.append(
            "Process names for listening ports are omitted because reading socket "
            "process ownership for other users requires root privileges."
        )

    sockets: list[ListeningSocket] = []
    source = ""

    ss_cmd = ["ss", "-tulnp"] if use_priv else ["ss", "-tuln"]
    ss_res = runner(ss_cmd)
    if ss_res.found and ss_res.error is None and ss_res.returncode == 0:
        sockets = parse_ss_output(ss_res.stdout)
        source = " ".join(ss_cmd)
    else:
        dedup: dict[tuple[str, str, int], ListeningSocket] = {}
        read_any = False
        for proto, path in _PROC_FILES:
            text, _ = reader(path)
            if text is None:
                continue
            read_any = True
            for sock in parse_proc_net(proto, text):
                dedup[(sock.protocol, sock.address, sock.port)] = sock
        if read_any:
            sockets = sorted(
                dedup.values(), key=lambda s: (s.exposure, s.port, s.protocol)
            )
            source = "/proc/net/*"

    if not source:
        return CheckResult(
            name="Listening network ports",
            status=Status.UNKNOWN,
            finding="Local listening sockets could not be inspected.",
            explanation=(
                "Neither ss -tuln nor /proc/net socket tables were readable, so "
                "exposed local services cannot be listed."
            ),
            limitations=limitations,
        )

    network_exposed = [s for s in sockets if s.exposure == "network"]
    loopback_only = [s for s in sockets if s.exposure == "loopback"]
    risky = [
        s for s in network_exposed if s.port in RISKY_EXPOSED_PORTS
    ]

    details = {
        "source": source,
        "total_listeners": len(sockets),
        "network_exposed_count": len(network_exposed),
        "loopback_only_count": len(loopback_only),
        "network_exposed": [s.to_dict() for s in network_exposed],
        "loopback_only": [s.to_dict() for s in loopback_only],
        "flagged_risky_ports": [
            {**s.to_dict(), "service_hint": RISKY_EXPOSED_PORTS[s.port]}
            for s in risky
        ],
    }

    if risky:
        port_list = ", ".join(
            f"{s.protocol}/{s.port} ({RISKY_EXPOSED_PORTS[s.port]})"
            for s in risky[:5]
        )
        return CheckResult(
            name="Listening network ports",
            status=Status.ATTENTION,
            finding=(
                f"{len(risky)} potentially risky/unencrypted port"
                f"{'s' if len(risky) != 1 else ''} exposed beyond loopback: {port_list}."
            ),
            explanation=(
                "Services bound to 0.0.0.0, ::, or a LAN IP can accept connections "
                "from other devices if the firewall permits them. Legacy or "
                "unencrypted protocols should be disabled or restricted to loopback."
            ),
            limitations=limitations,
            recommendations=[
                "Disable unused exposed services or bind them to 127.0.0.1/::1 and verify firewall rules."
            ],
            details=details,
        )

    if network_exposed:
        exposed_list = ", ".join(
            f"{s.protocol}/{s.port}" for s in network_exposed[:6]
        )
        if len(network_exposed) > 6:
            exposed_list += f", and {len(network_exposed) - 6} more"
        finding = (
            f"{len(network_exposed)} network-exposed listening port"
            f"{'s' if len(network_exposed) != 1 else ''} ({exposed_list}) and "
            f"{len(loopback_only)} loopback-only listener"
            f"{'s' if len(loopback_only) != 1 else ''}."
        )
    else:
        finding = (
            f"No network-exposed listening ports found "
            f"({len(loopback_only)} loopback-only listener"
            f"{'s' if len(loopback_only) != 1 else ''})."
        )

    return CheckResult(
        name="Listening network ports",
        status=Status.OK,
        finding=finding,
        explanation=(
            "Loopback-only listeners are only reachable from the local computer. "
            "Any network-exposed ports should match services you intentionally run."
        ),
        limitations=limitations,
        details=details,
    )
