# Port Manager MCP Server

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Protocol](https://img.shields.io/badge/MCP-1.0-orange.svg)](https://modelcontextprotocol.io/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A professional Model Context Protocol (MCP) server that empowers LLMs (like Claude) to manage local network ports and processes. Built on Python's `FastMCP` and `psutil`, it allows you to easily find which processes are occupying ports, list active connections, and terminate processes.

---

## Features

- **TCP and UDP Support**: Correctly maps TCP listening sockets and UDP bound sockets to their occupying processes.
- **Non-Blocking Metrics**: Collects memory and CPU usage without blocking the protocol thread.
- **Multi-Process Mapping**: Correctly aggregates and deduplicates results when multiple sockets are bound to the same port.
- **Process Termination**: Gracefully or forcefully terminate processes occupying specific ports.
- **Graceful Fallbacks**: Automatically falls back to iterating current user processes on systems with restrictive non-administrator permissions (macOS, Windows, Linux).

---

## Tools

### 1. `find_process_by_port`
Finds which process is occupying or listening on a specific network port.
- **Arguments**:
  - `port` (integer, required): The local port number (e.g. `3000`, `8080`, `5432`).
- **Response**: Details of the process (PID, Name, Status, Command-line args, CPU%, Memory RSS) or a message indicating no process was found.

### 2. `kill_process`
Terminate a process by its Process ID (PID).
- **Arguments**:
  - `pid` (integer, required): The Process ID to terminate.
  - `force` (boolean, optional, default: `true`): If `true`, forcefully terminates the process (`SIGKILL` / `TerminateProcess`). If `false`, sends a graceful termination request (`SIGTERM`).

---

## Resources

### `ports://active`
Streams a text-based, formatted table of all active ports.
- **Protocol**: TCP (Listening) or UDP (Bound)
- **Columns**: `PROTO`, `PORT`, `PID`, `PROCESS NAME`

---

## Installation

### Prerequisites
- Python 3.10 or higher
- [uv](https://github.com/astral-sh/uv) (recommended) or `pip`

### Setup
1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/port-manager-mcp.git
   cd port-manager-mcp
   ```

2. Sync dependencies:
   ```bash
   uv sync
   ```

---

## Configuration

To use this server with the Claude Desktop app, add it to your configuration file:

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
        "C:\\path\\to\\port-manager-mcp",
        "run",
        "port-manager-mcp"
      ]
    }
  }
}
```
> **Note**: Replace `C:\\path\\to\\port-manager-mcp` with the absolute path to your cloned repository.

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
