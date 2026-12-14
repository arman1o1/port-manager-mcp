"""FastMCP / MCPServer wiring for the Port Manager MCP Server."""

from __future__ import annotations

import logging
import sys

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from port_manager_mcp import __version__
from port_manager_mcp.scanner import (
    find_processes_on_port,
    format_active_ports_table,
    format_process_details,
    list_active_port_entries,
    terminate_process,
)

# Configure package logging exclusively on stderr so stdio MCP frames stay intact.
logger = logging.getLogger("port_manager_mcp")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

mcp = MCPServer(
    "Port-Manager",
    instructions=(
        "Inspect local TCP listening and UDP bound network ports, identify occupying "
        "processes, and safely terminate processes by PID."
    ),
    version=__version__,
)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Find Process by Port",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
def find_process_by_port(port: int) -> str:
    """Find which process is occupying or listening on a specific network port (TCP/UDP).

    Args:
        port: Local port number (1-65535), e.g. 3000, 8080, or 5432.
    """
    logger.info("Scanning connections for port %s...", port)
    try:
        processes = find_processes_on_port(port)
        return format_process_details(port, processes)
    except ValueError as exc:
        return f"Error: {exc}"
    except Exception as exc:
        logger.error("Error checking port %s: %s", port, exc)
        return f"Error scanning port {port}: {exc}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Active Ports",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
def list_active_ports(protocol: str = "all") -> str:
    """List all active listening TCP and/or bound UDP ports on the host system.

    Args:
        protocol: Filter by protocol: 'all', 'tcp', or 'udp' (default: 'all').
    """
    logger.info("Listing active ports (protocol=%s)...", protocol)
    try:
        entries = list_active_port_entries(protocol=protocol)
        return format_active_ports_table(entries)
    except ValueError as exc:
        return f"Error: {exc}"
    except Exception as exc:
        logger.error("Error listing active ports: %s", exc)
        return f"Failed to retrieve active port list: {exc}"


@mcp.tool(
    annotations=ToolAnnotations(
        title="Kill Process",
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=False,
    )
)
def kill_process(pid: int, force: bool = True, timeout: float = 3.0) -> str:
    """Forcefully or gracefully terminate a process by its Process ID (PID).

    Args:
        pid: Positive Process ID of the process to terminate.
        force: True to kill immediately (SIGKILL/TerminateProcess), False for graceful SIGTERM.
        timeout: Seconds to wait for the process to exit after signaling (default: 3.0).
    """
    logger.info("Attempting to terminate PID %s (force=%s, timeout=%s)...", pid, force, timeout)
    try:
        result = terminate_process(pid, force=force, timeout=timeout)
        return result.message
    except Exception as exc:
        logger.error("Error terminating PID %s: %s", pid, exc)
        return f"Error: Failed to terminate PID {pid}: {exc}"


@mcp.resource("ports://active", mime_type="text/plain")
def active_ports_resource() -> str:
    """Plain-text table of all active listening TCP and bound UDP ports on the host system."""
    return list_active_ports(protocol="all")
