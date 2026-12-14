"""Unit tests for port_manager_mcp.scanner."""

from __future__ import annotations

import os
import socket
from collections import namedtuple
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import psutil
import pytest

from port_manager_mcp.scanner import (
    ActivePortEntry,
    PortBinding,
    find_processes_on_port,
    format_active_ports_table,
    format_process_details,
    get_active_bindings,
    list_active_port_entries,
    normalize_protocol,
    terminate_process,
    validate_port,
)

Addr = namedtuple("Addr", ["ip", "port"])
SConn = namedtuple("SConn", ["fd", "family", "type", "laddr", "raddr", "status", "pid"])
PConn = namedtuple("PConn", ["fd", "family", "type", "laddr", "raddr", "status"])


def _make_mock_process(
    pid: int,
    name: str = "python",
    status: str = "running",
    cmdline: list[str] | None = None,
    cpu: float = 1.5,
    rss_bytes: int = 10 * 1024 * 1024,
) -> MagicMock:
    proc = MagicMock()
    proc.pid = pid
    proc.name.return_value = name
    proc.status.return_value = status
    proc.cmdline.return_value = cmdline if cmdline is not None else [name, "server.py"]
    proc.cpu_percent.return_value = cpu
    proc.memory_info.return_value = SimpleNamespace(rss=rss_bytes)
    proc.oneshot.return_value.__enter__.return_value = None
    proc.oneshot.return_value.__exit__.return_value = None
    return proc


class TestValidation:
    @pytest.mark.parametrize("port", [1, 80, 3000, 8080, 65535])
    def test_valid_ports(self, port: int) -> None:
        validate_port(port)

    @pytest.mark.parametrize("port", [0, -1, 65536, 99999, True, False])
    def test_invalid_ports_raise(self, port: Any) -> None:
        with pytest.raises(ValueError, match="Invalid port number"):
            validate_port(port)

    @pytest.mark.parametrize(
        ("raw", "expected"), [("all", "all"), ("TCP", "tcp"), (" udp ", "udp")]
    )
    def test_normalize_protocol_valid(self, raw: str, expected: str) -> None:
        assert normalize_protocol(raw) == expected

    def test_normalize_protocol_invalid(self) -> None:
        with pytest.raises(ValueError, match="Invalid protocol"):
            normalize_protocol("icmp")


class TestGetActiveBindings:
    def test_privileged_path_filters_deduplicates_and_sorts(self) -> None:
        conns = [
            # Established TCP connection should be ignored
            SConn(
                1,
                socket.AF_INET,
                socket.SOCK_STREAM,
                Addr("127.0.0.1", 5000),
                Addr("1.2.3.4", 443),
                psutil.CONN_ESTABLISHED,
                100,
            ),
            # Listening TCP on 8080 (duplicated)
            SConn(
                2,
                socket.AF_INET,
                socket.SOCK_STREAM,
                Addr("0.0.0.0", 8080),
                (),
                psutil.CONN_LISTEN,
                200,
            ),
            SConn(
                3,
                socket.AF_INET,
                socket.SOCK_STREAM,
                Addr("0.0.0.0", 8080),
                (),
                psutil.CONN_LISTEN,
                200,
            ),
            # Bound UDP on 53
            SConn(
                4,
                socket.AF_INET,
                socket.SOCK_DGRAM,
                Addr("127.0.0.1", 53),
                (),
                psutil.CONN_NONE,
                300,
            ),
            # Empty laddr ignored
            SConn(5, socket.AF_INET, socket.SOCK_DGRAM, (), (), psutil.CONN_NONE, 301),
        ]

        with patch("port_manager_mcp.scanner.psutil.net_connections", return_value=conns):
            all_bindings = get_active_bindings("all")
            tcp_bindings = get_active_bindings("tcp")
            udp_bindings = get_active_bindings("udp")

        assert all_bindings == [
            PortBinding(protocol="UDP", address="127.0.0.1", port=53, pid=300),
            PortBinding(protocol="TCP", address="0.0.0.0", port=8080, pid=200),
        ]
        assert tcp_bindings == [PortBinding(protocol="TCP", address="0.0.0.0", port=8080, pid=200)]
        assert udp_bindings == [PortBinding(protocol="UDP", address="127.0.0.1", port=53, pid=300)]

    def test_access_denied_fallback_preserves_pid_from_process(self) -> None:
        """Regression test: proc.net_connections() yields pconn objects without .pid."""
        pconn_tcp = PConn(
            3, socket.AF_INET, socket.SOCK_STREAM, Addr("127.0.0.1", 3000), (), psutil.CONN_LISTEN
        )
        pconn_udp = PConn(
            4, socket.AF_INET, socket.SOCK_DGRAM, Addr("0.0.0.0", 5353), (), psutil.CONN_NONE
        )

        proc_ok = MagicMock()
        proc_ok.pid = 4242
        proc_ok.net_connections.return_value = [pconn_tcp, pconn_udp]

        proc_denied = MagicMock()
        proc_denied.pid = 9999
        proc_denied.net_connections.side_effect = psutil.AccessDenied()

        with (
            patch(
                "port_manager_mcp.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()
            ),
            patch(
                "port_manager_mcp.scanner.psutil.process_iter", return_value=[proc_ok, proc_denied]
            ),
        ):
            bindings = get_active_bindings("all")

        assert bindings == [
            PortBinding(protocol="TCP", address="127.0.0.1", port=3000, pid=4242),
            PortBinding(protocol="UDP", address="0.0.0.0", port=5353, pid=4242),
        ]


class TestFindProcessesOnPort:
    def test_reports_both_tcp_and_udp_for_same_pid(self) -> None:
        bindings = [
            PortBinding(protocol="TCP", address="127.0.0.1", port=53, pid=500),
            PortBinding(protocol="TCP", address="::1", port=53, pid=500),
            PortBinding(protocol="UDP", address="127.0.0.1", port=53, pid=500),
        ]
        mock_proc = _make_mock_process(500, name="dnsmasq", cmdline=["dnsmasq", "--no-daemon"])

        with (
            patch("port_manager_mcp.scanner.get_active_bindings", return_value=bindings),
            patch("port_manager_mcp.scanner.psutil.Process", return_value=mock_proc),
        ):
            results = find_processes_on_port(53)

        assert len(results) == 2
        assert results[0].protocol == "TCP"
        assert results[0].addresses == ("127.0.0.1", "::1")
        assert results[1].protocol == "UDP"
        assert results[1].addresses == ("127.0.0.1",)
        formatted = format_process_details(53, results)
        assert "127.0.0.1, ::1" in formatted
        assert "port 53 (TCP)" in formatted
        assert "port 53 (UDP)" in formatted

    def test_handles_access_denied_and_no_such_process(self) -> None:
        bindings = [
            PortBinding(protocol="TCP", address="0.0.0.0", port=80, pid=10),
            PortBinding(protocol="TCP", address="0.0.0.0", port=80, pid=11),
        ]

        def fake_process(pid: int) -> MagicMock:
            if pid == 10:
                raise psutil.AccessDenied()
            raise psutil.NoSuchProcess(pid)

        with (
            patch("port_manager_mcp.scanner.get_active_bindings", return_value=bindings),
            patch("port_manager_mcp.scanner.psutil.Process", side_effect=fake_process),
        ):
            results = find_processes_on_port(80)

        assert len(results) == 1
        assert results[0].pid == 10
        assert results[0].name == "Access Denied"

    def test_live_ephemeral_tcp_socket_detection(self) -> None:
        """Integration check against a real bound localhost TCP socket."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            results = find_processes_on_port(port)

        assert len(results) >= 1
        pids = {p.pid for p in results}
        assert os.getpid() in pids


class TestListActivePorts:
    def test_caches_process_name_lookups_per_pid(self) -> None:
        bindings = [
            PortBinding(protocol="TCP", address="127.0.0.1", port=8000, pid=777),
            PortBinding(protocol="TCP", address="127.0.0.1", port=8001, pid=777),
            PortBinding(protocol="UDP", address="0.0.0.0", port=9000, pid=None),
        ]
        mock_proc = MagicMock()
        mock_proc.name.return_value = "uvicorn"

        with (
            patch("port_manager_mcp.scanner.get_active_bindings", return_value=bindings),
            patch("port_manager_mcp.scanner.psutil.Process", return_value=mock_proc) as proc_cls,
        ):
            entries = list_active_port_entries("all")

        assert proc_cls.call_count == 1
        assert entries == [
            ActivePortEntry("TCP", "127.0.0.1", 8000, 777, "uvicorn"),
            ActivePortEntry("TCP", "127.0.0.1", 8001, 777, "uvicorn"),
            ActivePortEntry("UDP", "0.0.0.0", 9000, None, "Unknown"),
        ]
        table = format_active_ports_table(entries)
        assert "PROTO" in table
        assert "ADDRESS" in table
        assert "uvicorn" in table
        assert "9000" in table

    def test_empty_table_message(self) -> None:
        assert format_active_ports_table([]) == "No active listening TCP or bound UDP ports found."


class TestTerminateProcess:
    @pytest.mark.parametrize("bad_pid", [0, -5, True, False])
    def test_rejects_invalid_pid(self, bad_pid: Any) -> None:
        result = terminate_process(bad_pid)
        assert not result.success
        assert result.action == "rejected"

    def test_rejects_negative_timeout(self) -> None:
        result = terminate_process(99999, timeout=-1.0)
        assert not result.success
        assert "Timeout" in result.message

    def test_blocks_self_and_parent_termination(self) -> None:
        self_res = terminate_process(os.getpid())
        assert not self_res.success
        assert self_res.action == "blocked"
        assert "server itself" in self_res.message

        parent_res = terminate_process(os.getppid())
        assert not parent_res.success
        assert parent_res.action == "blocked"
        assert "parent process" in parent_res.message

    def test_force_kill_success(self) -> None:
        mock_proc = MagicMock()
        mock_proc.name.return_value = "node"
        mock_proc.wait.return_value = 0

        with patch("port_manager_mcp.scanner.psutil.Process", return_value=mock_proc):
            result = terminate_process(12345, force=True, timeout=2.0)

        assert result.success
        mock_proc.kill.assert_called_once()
        mock_proc.wait.assert_called_once_with(timeout=2.0)
        assert "forcefully killed" in result.message

    def test_graceful_terminate_timeout(self) -> None:
        mock_proc = MagicMock()
        mock_proc.name.return_value = "java"
        mock_proc.wait.side_effect = psutil.TimeoutExpired(seconds=1.0, pid=12345)

        with patch("port_manager_mcp.scanner.psutil.Process", return_value=mock_proc):
            result = terminate_process(12345, force=False, timeout=1.0)

        assert not result.success
        mock_proc.terminate.assert_called_once()
        assert "did not exit" in result.message

    def test_no_such_process_and_access_denied(self) -> None:
        with patch(
            "port_manager_mcp.scanner.psutil.Process", side_effect=psutil.NoSuchProcess(123)
        ):
            res_missing = terminate_process(123)
        assert not res_missing.success
        assert "No process with PID 123" in res_missing.message

        with patch("port_manager_mcp.scanner.psutil.Process", side_effect=psutil.AccessDenied(123)):
            res_denied = terminate_process(123)
        assert not res_denied.success
        assert "Access denied" in res_denied.message
