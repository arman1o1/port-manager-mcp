"""Command-line entry point for the Port Manager MCP Server."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from typing import Literal, cast

from port_manager_mcp import __version__
from port_manager_mcp.server import logger, mcp

TransportName = Literal["stdio", "sse", "streamable-http"]


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="port-manager-mcp",
        description="Run the Port Manager Model Context Protocol (MCP) server.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "sse", "streamable-http"),
        default="stdio",
        help="MCP transport protocol to serve over (default: stdio).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
        help="Logging verbosity written to stderr (default: INFO).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Parse CLI arguments and start the MCP server."""
    args = build_parser().parse_args(argv)
    logger.setLevel(getattr(logging, args.log_level))
    transport = cast(TransportName, args.transport)
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
