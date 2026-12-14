"""Pure network-port scanning and process-termination helpers backed by psutil."""

from __future__ import annotations

import os
import socket
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

import psutil

MIN_PORT = 1
MAX_PORT = 65535
VALID_PROTOCOLS = frozenset({"all", "tcp", "udp"})
ProtocolName = Literal["TCP", "UDP"]


@dataclass(frozen=True, slots=True)
class PortBinding:
    """Normalized active TCP-listening or UDP-bound socket entry."""

    protocol: ProtocolName
    address: str
    port: int
    pid: int | None


@dataclass(frozen=True, slots=True)
class ProcessDetails:
    """Metadata for a process occupying a specific port and protocol."""

    pid: int
    protocol: ProtocolName
    port: int
    addresses: tuple[str, ...]
    name: str
    status: str
    cmdline: str
    cpu_percent: str
    memory_rss: str


@dataclass(frozen=True, slots=True)
class ActivePortEntry:
    """Single row in the active listening/bound ports table."""

    protocol: ProtocolName
    address: str
    port: int
    pid: int | None
    process_name: str


@dataclass(frozen=True, slots=True)
class KillResult:
    """Outcome of a process termination attempt."""

    success: bool
    pid: int
    process_name: str | None
    action: str
    message: str


def validate_port(port: int) -> None:
    """Validate that a port number is an integer in [1, 65535]."""
    if isinstance(port, bool) or not isinstance(port, int) or not (MIN_PORT <= port <= MAX_PORT):
        raise ValueError(
            f"Invalid port number {port!r}. "
            f"Port must be an integer between {MIN_PORT} and {MAX_PORT}."
        )


def normalize_protocol(protocol: str) -> str:
    """Validate and normalize the protocol filter ('all', 'tcp', or 'udp')."""
    normalized = protocol.strip().lower()
    if normalized not in VALID_PROTOCOLS:
        allowed = ", ".join(sorted(VALID_PROTOCOLS))
        raise ValueError(f"Invalid protocol {protocol!r}. Must be one of: {allowed}.")
    return normalized


def _extract_binding(
    conn_type: int,
    conn_status: str,
    laddr: object,
    pid: int | None,
    protocol_filter: str,
) -> PortBinding | None:
    """Convert a raw psutil connection into a PortBinding if it is active TCP LISTEN or UDP."""
    if not laddr or not hasattr(laddr, "port") or not hasattr(laddr, "ip"):
        return None

    is_tcp = conn_type == socket.SOCK_STREAM
    is_udp = conn_type == socket.SOCK_DGRAM

    if is_tcp and conn_status == psutil.CONN_LISTEN:
        proto: ProtocolName = "TCP"
    elif is_udp:
        proto = "UDP"
    else:
        return None

    if protocol_filter != "all" and proto.lower() != protocol_filter:
        return None

    ip = str(laddr.ip) or "*"
    port = int(laddr.port)
    return PortBinding(protocol=proto, address=ip, port=port, pid=pid)


def get_active_bindings(protocol: str = "all") -> list[PortBinding]:
    """Return deduplicated, sorted active TCP listening and UDP bound sockets.

    Falls back to iterating accessible processes when system-wide socket enumeration
    raises ``psutil.AccessDenied`` (e.g., non-root macOS/Linux).
    """
    proto_filter = normalize_protocol(protocol)
    seen: set[PortBinding] = set()

    try:
        for conn in psutil.net_connections(kind="inet"):
            binding = _extract_binding(
                conn_type=conn.type,
                conn_status=conn.status,
                laddr=conn.laddr,
                pid=conn.pid,
                protocol_filter=proto_filter,
            )
            if binding is not None:
                seen.add(binding)
    except psutil.AccessDenied:
        for proc in psutil.process_iter(["pid"]):
            try:
                proc_pid = proc.pid
                for pconn in proc.net_connections(kind="inet"):
                    binding = _extract_binding(
                        conn_type=pconn.type,
                        conn_status=pconn.status,
                        laddr=pconn.laddr,
                        pid=proc_pid,
                        protocol_filter=proto_filter,
                    )
                    if binding is not None:
                        seen.add(binding)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue

    return sorted(
        seen,
        key=lambda b: (b.port, b.protocol, b.address, b.pid if b.pid is not None else -1),
    )


def find_processes_on_port(port: int) -> list[ProcessDetails]:
    """Find all active processes listening (TCP) or bound (UDP) on ``port``."""
    validate_port(port)
    bindings = [b for b in get_active_bindings("all") if b.port == port and b.pid is not None]

    # Group bound addresses by (pid, protocol) so dual TCP+UDP processes report both protocols.
    grouped: dict[tuple[int, ProtocolName], list[str]] = {}
    for binding in bindings:
        assert binding.pid is not None
        key = (binding.pid, binding.protocol)
        addrs = grouped.setdefault(key, [])
        if binding.address not in addrs:
            addrs.append(binding.address)

    results: list[ProcessDetails] = []
    for (pid, proto), addresses in sorted(
        grouped.items(), key=lambda item: (item[0][1], item[0][0])
    ):
        try:
            proc = psutil.Process(pid)
            with proc.oneshot():
                name = proc.name()
                status: str = proc.status()
                cmdline_parts = proc.cmdline()
                cmdline = " ".join(cmdline_parts) if cmdline_parts else name
                cpu = f"{proc.cpu_percent(interval=None)}%"
                mem = f"{proc.memory_info().rss / (1024 * 1024):.2f} MB"
        except psutil.AccessDenied:
            name = "Access Denied"
            status = "Unknown"
            cmdline = "Access Denied"
            cpu = "Access Denied"
            mem = "Access Denied"
        except psutil.NoSuchProcess:
            continue

        results.append(
            ProcessDetails(
                pid=pid,
                protocol=proto,
                port=port,
                addresses=tuple(sorted(addresses)),
                name=name,
                status=status,
                cmdline=cmdline,
                cpu_percent=cpu,
                memory_rss=mem,
            )
        )

    return results


def list_active_port_entries(protocol: str = "all") -> list[ActivePortEntry]:
    """Return sorted active port entries with cached per-PID process names."""
    bindings = get_active_bindings(protocol=protocol)
    name_cache: dict[int, str] = {}
    entries: list[ActivePortEntry] = []

    for binding in bindings:
        proc_name = "Unknown"
        if binding.pid is not None:
            if binding.pid not in name_cache:
                try:
                    name_cache[binding.pid] = psutil.Process(binding.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    name_cache[binding.pid] = "Unknown"
            proc_name = name_cache[binding.pid]

        entries.append(
            ActivePortEntry(
                protocol=binding.protocol,
                address=binding.address,
                port=binding.port,
                pid=binding.pid,
                process_name=proc_name,
            )
        )

    return entries


def format_process_details(port: int, processes: Sequence[ProcessDetails]) -> str:
    """Format process inspection results into human-readable text for MCP responses."""
    if not processes:
        return f"No process found occupying port {port}."

    blocks = []
    for proc in processes:
        addrs = ", ".join(proc.addresses)
        blocks.append(
            f"Found active process occupying port {proc.port} ({proc.protocol}):\n"
            f"- PID: {proc.pid}\n"
            f"- Address: {addrs}\n"
            f"- Name: {proc.name}\n"
            f"- Status: {proc.status}\n"
            f"- Command: {proc.cmdline}\n"
            f"- CPU %: {proc.cpu_percent}\n"
            f"- Memory (RSS): {proc.memory_rss}"
        )
    return "\n\n".join(blocks)


def format_active_ports_table(entries: Sequence[ActivePortEntry]) -> str:
    """Format active port entries as a fixed-width plain-text table."""
    if not entries:
        return "No active listening TCP or bound UDP ports found."

    addr_width = max(15, max(len(e.address) for e in entries))
    header = f"{'PROTO':<6} {'ADDRESS':<{addr_width}} {'PORT':<8} {'PID':<8} {'PROCESS NAME'}"
    separator = "-" * (len(header) + 8)
    lines = [header, separator]

    for entry in entries:
        pid_str = str(entry.pid) if entry.pid is not None else "-"
        lines.append(
            f"{entry.protocol:<6} {entry.address:<{addr_width}} "
            f"{entry.port:<8} {pid_str:<8} {entry.process_name}"
        )

    return "\n".join(lines)


def terminate_process(pid: int, *, force: bool = True, timeout: float = 3.0) -> KillResult:
    """Safely terminate or kill a process by PID with self-protection and exit verification."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return KillResult(
            success=False,
            pid=pid if isinstance(pid, int) and not isinstance(pid, bool) else -1,
            process_name=None,
            action="rejected",
            message=f"Error: Invalid PID {pid!r}. PID must be a positive integer.",
        )

    if timeout < 0:
        return KillResult(
            success=False,
            pid=pid,
            process_name=None,
            action="rejected",
            message="Error: Timeout must be non-negative.",
        )

    current_pid = os.getpid()
    parent_pid = os.getppid()
    if pid == current_pid:
        return KillResult(
            success=False,
            pid=pid,
            process_name=None,
            action="blocked",
            message=(
                f"Error: Refusing to terminate the port-manager-mcp server itself (PID: {pid})."
            ),
        )
    if pid == parent_pid:
        return KillResult(
            success=False,
            pid=pid,
            process_name=None,
            action="blocked",
            message=f"Error: Refusing to terminate the parent process (PID: {pid}).",
        )

    try:
        proc = psutil.Process(pid)
        try:
            name = proc.name()
        except psutil.AccessDenied:
            name = "Unknown"

        if force:
            proc.kill()
            action = "forcefully killed"
        else:
            proc.terminate()
            action = "terminated"

        try:
            proc.wait(timeout=timeout)
        except psutil.TimeoutExpired:
            return KillResult(
                success=False,
                pid=pid,
                process_name=name,
                action=f"{action} (timed out)",
                message=(
                    f"Warning: Sent {'kill' if force else 'terminate'} signal to process "
                    f"'{name}' (PID: {pid}), but it did not exit within {timeout:.1f}s."
                ),
            )

        return KillResult(
            success=True,
            pid=pid,
            process_name=name,
            action=action,
            message=f"Successfully {action} process '{name}' (PID: {pid}).",
        )
    except psutil.NoSuchProcess:
        return KillResult(
            success=False,
            pid=pid,
            process_name=None,
            action="not_found",
            message=f"Error: No process with PID {pid} exists.",
        )
    except psutil.AccessDenied:
        return KillResult(
            success=False,
            pid=pid,
            process_name=None,
            action="access_denied",
            message=f"Error: Access denied. Insufficient permissions to terminate PID {pid}.",
        )
