# Port Manager MCP Server

[![CI](https://github.com/arman1o1/port-manager-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/arman1o1/port-manager-mcp/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Protocol](https://img.shields.io/badge/MCP-2.0-orange.svg)](https://modelcontextprotocol.io/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A Model Context Protocol (MCP) server that enables LLM clients (such as Claude Desktop, Cursor, or Gemini CLI) to inspect local network ports, identify occupying processes, and safely terminate processes by PID. Built on Python's official `mcp` v2 `MCPServer` and `psutil`.

## Features

- **TCP and UDP Support**: Maps TCP listening sockets and UDP bound sockets to their occupying processes, preserving both protocols when a process binds TCP and UDP on the same port.
- **Bind Address Visibility**: Displays bind addresses (`127.0.0.1`, `0.0.0.0`, `::`, etc.) alongside port numbers and PIDs, sorted deterministically and deduplicated.
- **Non-Blocking, Low-Syscall Inspection**: Uses `psutil.Process.oneshot()` and per-PID process name caching without writing anything to `stdout` (all logs go strictly to `stderr`).
- **Safe Process Termination**: Supports forceful (`SIGKILL` / `TerminateProcess`) or graceful (`SIGTERM`) termination with exit-timeout verification and built-in guards preventing self-termination or parent-process termination.
- **Graceful Non-Privileged Fallback**: Automatically falls back to iterating accessible user processes when system-wide socket enumeration raises `AccessDenied` on macOS, Linux, or Windows.
- **MCP Tool Annotations**: Exposes `read_only_hint` and `destructive_hint` metadata so MCP clients can prompt appropriately before destructive actions.

## Tools

### 1. `find_process_by_port`
Find which process is occupying or listening on a specific local network port (TCP/UDP).

- **Arguments**:
  - `port` (`int`, required): Local port number (`1`–`65535`), e.g. `3000`, `8080`, `5432`.
- **Returns**: Process details (PID, bind addresses, name, status, command line, CPU %, memory RSS) or a clear not-found/error message.

### 2. `list_active_ports`
List all active listening TCP and/or bound UDP ports on the host system as a formatted table.

- **Arguments**:
  - `protocol` (`str`, optional, default: `"all"`): Filter by `"all"`, `"tcp"`, or `"udp"`.
- **Returns**: Sorted, deduplicated table with `PROTO`, `ADDRESS`, `PORT`, `PID`, and `PROCESS NAME`.

### 3. `kill_process`
Forcefully or gracefully terminate a process by its Process ID (PID).

- **Arguments**:
  - `pid` (`int`, required): Positive Process ID to terminate.
  - `force` (`bool`, optional, default: `true`): `true` for immediate kill (`SIGKILL` / `TerminateProcess`), `false` for graceful `SIGTERM`.
  - `timeout` (`float`, optional, default: `3.0`): Seconds to wait for the process to exit after signaling.
- **Safety Guards**: Rejects invalid PIDs (`<= 0`) and refuses to terminate the MCP server itself or its parent process.

## Resources

### `ports://active`
Returns the same plain-text formatted table of all active listening TCP and bound UDP ports (`mime_type: text/plain`).

## Installation

### Prerequisites
- Python 3.10 or higher
- [uv](https://github.com/astral-sh/uv) (recommended) or `pip`

### Setup with `uv`
```bash
git clone https://github.com/arman1o1/port-manager-mcp.git
cd port-manager-mcp
uv sync
```

### Setup with `pip`
```bash
git clone https://github.com/arman1o1/port-manager-mcp.git
cd port-manager-mcp
pip install -e .
```

### Running from the CLI
```bash
port-manager-mcp --help
port-manager-mcp --transport stdio
# Or as a module:
python -m port_manager_mcp
```

## Configuration

### Claude Desktop Configuration
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`

Add the following to the `mcpServers` object:

```json
{
  "mcpServers": {
    "port-manager": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/port-manager-mcp",
        "run",
        "port-manager-mcp"
      ]
    }
  }
}
```

> Replace `/path/to/port-manager-mcp` (or `C:\\path\\to\\port-manager-mcp` on Windows) with the absolute path to your cloned repository.

## Development

Install development dependencies and run all quality checks:

```bash
uv pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src tests
pytest --cov=port_manager_mcp --cov-report=term-missing
```

## License

This project is licensed under the MIT License – see the [LICENSE](LICENSE) file for details.
