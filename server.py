import logging
import sys
import socket
import psutil
from mcp.server.fastmcp import FastMCP

# 1. Initialize the MCP Server
mcp = FastMCP("Port-Manager")

# Configure logging to write exclusively to stderr. 
# Writing to stdout will corrupt the protocol channel.
logging.basicConfig(level=logging.INFO, stream=sys.stderr)
logger = logging.getLogger(__name__)

# Helper to retrieve active network connections with non-privileged fallback
def get_connections():
    try:
        return psutil.net_connections(kind='inet')
    except psutil.AccessDenied:
        # Fallback for macOS and non-root users: iterate over own processes
        connections = []
        for proc in psutil.process_iter(['pid']):
            try:
                connections.extend(proc.net_connections(kind='inet'))
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        return connections

# 2. Register Tool: Find process occupying a specific port
@mcp.tool()
def find_process_by_port(port: int) -> str:
    """Find which process is occupying or listening on a specific network port (TCP/UDP).
    
    Args:
        port: The local port number (e.g. 3000, 8080, 5432) to inspect.
    """
    logger.info(f"Scanning connections for port {port}...")
    try:
        connections = get_connections()
        matches = []
        seen_pids = set()
        for conn in connections:
            if conn.laddr and conn.laddr.port == port:
                is_tcp = conn.type == socket.SOCK_STREAM
                is_udp = conn.type == socket.SOCK_DGRAM
                
                # Check for listening TCP or bound UDP
                if (is_tcp and conn.status == psutil.CONN_LISTEN) or is_udp:
                    pid = conn.pid
                    if pid is None or pid in seen_pids:
                        continue
                    seen_pids.add(pid)
                    
                    # Fetch details of the process, handling permission errors gracefully
                    try:
                        proc = psutil.Process(pid)
                        name = proc.name()
                        status = proc.status()
                        cmdline = " ".join(proc.cmdline())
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
                    
                    proto = "TCP" if is_tcp else "UDP"
                    matches.append(
                        f"Found active process occupying port {port} ({proto}):\n"
                        f"- PID: {pid}\n"
                        f"- Name: {name}\n"
                        f"- Status: {status}\n"
                        f"- Command: {cmdline}\n"
                        f"- CPU %: {cpu}\n"
                        f"- Memory (RSS): {mem}"
                    )
        if not matches:
            return f"No process found occupying port {port}."
        return "\n\n".join(matches)
    except Exception as e:
        logger.error(f"Error checking port {port}: {str(e)}")
        return f"Error scanning port {port}: {str(e)}"

# 3. Register Tool: Terminate process by PID
@mcp.tool()
def kill_process(pid: int, force: bool = True) -> str:
    """Forcefully or gracefully terminate a process by its Process ID (PID).
    
    Args:
        pid: The Process ID of the process to kill.
        force: True to kill instantly (SIGKILL/TerminateProcess), False to request exit (SIGTERM).
    """
    logger.info(f"Attempting to terminate PID {pid} (force={force})...")
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        
        # Kill the process
        if force:
            proc.kill()
            action = "forcefully killed"
        else:
            proc.terminate()
            action = "terminated"
            
        return f"Successfully {action} process '{name}' (PID: {pid})."
    except psutil.NoSuchProcess:
        return f"Error: No process with PID {pid} exists."
    except psutil.AccessDenied:
        return f"Error: Access denied. Insufficient permissions to terminate PID {pid}."
    except Exception as e:
        logger.error(f"Error terminating PID {pid}: {str(e)}")
        return f"Error: Failed to terminate PID {pid}: {str(e)}"

# 4. Register Resource: Stream list of active listening ports
@mcp.resource("ports://active")
def list_active_ports() -> str:
    """Return a plain text list of all active listening TCP and occupying UDP ports on the host system."""
    logger.info("Generating list of active ports...")
    try:
        connections = get_connections()
        lines = [f"{'PROTO':<6} {'PORT':<8} {'PID':<8} {'PROCESS NAME':<20}"]
        lines.append("-" * 46)
        
        for conn in connections:
            is_tcp = conn.type == socket.SOCK_STREAM
            is_udp = conn.type == socket.SOCK_DGRAM
            
            if (is_tcp and conn.status == psutil.CONN_LISTEN) or is_udp:
                pid = conn.pid
                port = conn.laddr.port if conn.laddr else None
                if port is None:
                    continue
                name = "Unknown"
                if pid is not None:
                    try:
                        name = psutil.Process(pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                pid_str = str(pid) if pid is not None else ""
                proto = "TCP" if is_tcp else "UDP"
                lines.append(f"{proto:<6} {port:<8} {pid_str:<8} {name:<20}")
                
        return "\n".join(lines)
    except Exception as e:
        logger.error(f"Error listing active ports: {str(e)}")
        return f"Failed to retrieve active port lists: {str(e)}"

if __name__ == "__main__":
    mcp.run()
