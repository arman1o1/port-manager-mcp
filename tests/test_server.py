"""MCP server registration, tool invocation, and CLI tests."""

from __future__ import annotations

import asyncio
import os
from unittest.mock import patch

import pytest

from port_manager_mcp import __version__
from port_manager_mcp.cli import build_parser
from port_manager_mcp.scanner import ActivePortEntry, KillResult, ProcessDetails
from port_manager_mcp.server import (
    active_ports_resource,
    find_process_by_port,
    kill_process,
    list_active_ports,
    mcp,
)


def test_mcp_tools_and_resources_registered() -> None:
    tools = asyncio.run(mcp.list_tools())
    tool_names = {tool.name for tool in tools}
    assert {"find_process_by_port", "list_active_ports", "kill_process"}.issubset(tool_names)

    resources = asyncio.run(mcp.list_resources())
    resource_uris = {str(res.uri) for res in resources}
    assert "ports://active" in resource_uris


def test_mcp_tool_annotations() -> None:
    tools = {tool.name: tool for tool in asyncio.run(mcp.list_tools())}
    assert tools["find_process_by_port"].annotations is not None
    assert tools["find_process_by_port"].annotations.read_only_hint is True
    assert tools["list_active_ports"].annotations is not None
    assert tools["list_active_ports"].annotations.read_only_hint is True
    assert tools["kill_process"].annotations is not None
    assert tools["kill_process"].annotations.destructive_hint is True


def test_find_process_by_port_tool_validation_and_output() -> None:
    assert "Invalid port number" in find_process_by_port(0)
    assert "Invalid port number" in find_process_by_port(70000)

    sample = [
        ProcessDetails(
            pid=4321,
            protocol="TCP",
            port=8080,
            addresses=("127.0.0.1",),
            name="python",
            status="running",
            cmdline="python -m http.server 8080",
            cpu_percent="0.0%",
            memory_rss="12.50 MB",
        )
    ]
    with patch("port_manager_mcp.server.find_processes_on_port", return_value=sample):
        out = find_process_by_port(8080)
    assert "PID: 4321" in out
    assert "Address: 127.0.0.1" in out


def test_list_active_ports_tool_and_resource() -> None:
    entries = [ActivePortEntry("TCP", "127.0.0.1", 8080, 1234, "uvicorn")]
    with patch("port_manager_mcp.server.list_active_port_entries", return_value=entries):
        tool_out = list_active_ports("tcp")
        res_out = active_ports_resource()

    assert "uvicorn" in tool_out
    assert "8080" in res_out
    assert "Invalid protocol" in list_active_ports("sctp")


def test_kill_process_tool_forwards_to_scanner() -> None:
    fake_result = KillResult(
        success=True,
        pid=9876,
        process_name="node",
        action="terminated",
        message="Successfully terminated process 'node' (PID: 9876).",
    )
    with patch("port_manager_mcp.server.terminate_process", return_value=fake_result) as mock_term:
        msg = kill_process(9876, force=False, timeout=5.0)

    mock_term.assert_called_once_with(9876, force=False, timeout=5.0)
    assert msg == fake_result.message


def test_kill_process_blocks_current_pid_via_tool() -> None:
    msg = kill_process(os.getpid())
    assert "Refusing to terminate" in msg


def test_cli_parser_defaults_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    args = parser.parse_args([])
    assert args.transport == "stdio"
    assert args.log_level == "INFO"

    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert __version__ in captured.out
