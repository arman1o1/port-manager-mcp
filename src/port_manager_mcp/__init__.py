"""Port Manager MCP Server package."""

from port_manager_mcp.scanner import ActivePortEntry, KillResult, PortBinding, ProcessDetails

__version__ = "0.2.0"

__all__ = [
    "ActivePortEntry",
    "KillResult",
    "PortBinding",
    "ProcessDetails",
    "__version__",
]
