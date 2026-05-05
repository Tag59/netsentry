"""Unit tests for netsentry.core.port_scanner and cli.parse_ports."""

import sys
from unittest.mock import MagicMock, patch

import pytest

from netsentry.cli import parse_ports
from netsentry.core.host_discovery import Host
from netsentry.core.port_scanner import (
    TOP_PORTS,
    PortResult,
    connect_scan,
    scan_ports,
    syn_scan,
    udp_scan,
)


# ---------------------------------------------------------------------------
# parse_ports
# ---------------------------------------------------------------------------

class TestParsePorts:
    def test_single_port(self):
        assert parse_ports("80") == [80]

    def test_multiple_ports(self):
        assert parse_ports("22,80,443") == [22, 80, 443]

    def test_port_range(self):
        result = parse_ports("1-5")
        assert result == [1, 2, 3, 4, 5]

    def test_mixed(self):
        result = parse_ports("22,80,1000-1002,443")
        assert result == [22, 80, 443, 1000, 1001, 1002]

    def test_deduplication(self):
        result = parse_ports("80,80,80")
        assert result == [80]

    def test_result_is_sorted(self):
        result = parse_ports("443,22,80")
        assert result == sorted(result)

    def test_invalid_string(self):
        import argparse
        with pytest.raises(argparse.ArgumentTypeError):
            parse_ports("abc")

    def test_port_zero_is_invalid(self):
        import argparse
        with pytest.raises(argparse.ArgumentTypeError):
            parse_ports("0")

    def test_port_above_65535_is_invalid(self):
        import argparse
        with pytest.raises(argparse.ArgumentTypeError):
            parse_ports("65536")

    def test_inverted_range(self):
        import argparse
        with pytest.raises(argparse.ArgumentTypeError):
            parse_ports("100-50")


# ---------------------------------------------------------------------------
# PortResult dataclass
# ---------------------------------------------------------------------------

class TestPortResult:
    def test_defaults(self):
        r = PortResult(port=80)
        assert r.protocol == "tcp"
        assert r.state == "closed"
        assert r.service == ""
        assert r.version == ""
        assert r.banner == ""

    def test_custom_values(self):
        r = PortResult(port=22, state="open", service="ssh", version="OpenSSH 8.9")
        assert r.port == 22
        assert r.state == "open"
        assert r.service == "ssh"
        assert r.version == "OpenSSH 8.9"


# ---------------------------------------------------------------------------
# TOP_PORTS
# ---------------------------------------------------------------------------

class TestTopPorts:
    def test_has_100_entries(self):
        assert len(TOP_PORTS) == 100

    def test_common_ports_present(self):
        for port in (22, 80, 443, 3306, 5432):
            assert port in TOP_PORTS

    def test_values_are_strings(self):
        assert all(isinstance(v, str) for v in TOP_PORTS.values())


# ---------------------------------------------------------------------------
# connect_scan (mocked socket)
# ---------------------------------------------------------------------------

def _make_mock_socket(connect_ex_return: int):
    """Return a mock socket context manager with connect_ex stubbed."""
    mock_sock = MagicMock()
    mock_sock.connect_ex.return_value = connect_ex_return
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)
    return mock_sock


class TestConnectScan:
    def test_open_port(self):
        mock_sock = _make_mock_socket(connect_ex_return=0)
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            results = connect_scan("127.0.0.1", [80], timeout=0.1)
        assert len(results) == 1
        assert results[0].state == "open"
        assert results[0].port == 80

    def test_closed_port(self):
        mock_sock = _make_mock_socket(connect_ex_return=111)  # ECONNREFUSED
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            results = connect_scan("127.0.0.1", [9999], timeout=0.1)
        assert results[0].state == "closed"

    def test_filtered_on_timeout(self):
        import socket as _socket
        mock_sock = MagicMock()
        mock_sock.connect_ex.side_effect = _socket.timeout("timed out")
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            results = connect_scan("10.0.0.1", [80], timeout=0.1)
        assert results[0].state == "filtered"

    def test_results_sorted_by_port(self):
        returns = {22: 0, 443: 0, 80: 111}

        def side_effect(ip_port):
            return returns[ip_port[1]]

        mock_sock = MagicMock()
        mock_sock.connect_ex.side_effect = lambda x: returns[x[1]]
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)

        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            results = connect_scan("127.0.0.1", [443, 22, 80], timeout=0.1)

        ports = [r.port for r in results]
        assert ports == sorted(ports)

    def test_service_name_populated(self):
        mock_sock = _make_mock_socket(connect_ex_return=0)
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            results = connect_scan("127.0.0.1", [22], timeout=0.1)
        assert results[0].service == "ssh"

    def test_unknown_port_has_empty_service(self):
        mock_sock = _make_mock_socket(connect_ex_return=0)
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            results = connect_scan("127.0.0.1", [59999], timeout=0.1)
        assert results[0].service == ""


# ---------------------------------------------------------------------------
# syn_scan (mocked scapy)
# ---------------------------------------------------------------------------

class TestSynScan:
    def _make_scapy_mock(self, flags_int: int | None, has_tcp: bool = True):
        scapy_mock = MagicMock()
        reply = MagicMock() if flags_int is not None else None
        if reply is not None:
            reply.haslayer.return_value = has_tcp
            tcp_layer = MagicMock()
            tcp_layer.flags = flags_int
            reply.getlayer.return_value = tcp_layer
        scapy_mock.sr1.return_value = reply
        return scapy_mock

    def test_syn_ack_means_open(self):
        scapy_mock = self._make_scapy_mock(flags_int=0x12)
        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            results = syn_scan("192.168.1.1", [80], timeout=0.1)
        assert results[0].state == "open"

    def test_rst_means_closed(self):
        scapy_mock = self._make_scapy_mock(flags_int=0x14)  # RST-ACK
        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            results = syn_scan("192.168.1.1", [80], timeout=0.1)
        assert results[0].state == "closed"

    def test_no_reply_means_filtered(self):
        scapy_mock = self._make_scapy_mock(flags_int=None)
        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            results = syn_scan("192.168.1.1", [80], timeout=0.1)
        assert results[0].state == "filtered"

    def test_results_sorted(self):
        scapy_mock = MagicMock()
        reply = MagicMock()
        reply.haslayer.return_value = False  # → filtered for all
        scapy_mock.sr1.return_value = reply
        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            results = syn_scan("192.168.1.1", [443, 22, 80], timeout=0.1)
        ports = [r.port for r in results]
        assert ports == sorted(ports)


# ---------------------------------------------------------------------------
# scan_ports (orchestration)
# ---------------------------------------------------------------------------

class TestScanPorts:
    def test_connect_method_populates_host_ports(self):
        mock_sock = _make_mock_socket(connect_ex_return=0)
        host = Host(ip="127.0.0.1")
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            result = scan_ports(host, ports=[22, 80], method="connect", timeout=0.1)
        assert result is host
        assert len(host.ports) == 2
        assert all(p.state == "open" for p in host.ports)

    def test_invalid_method_raises(self):
        host = Host(ip="127.0.0.1")
        with pytest.raises(ValueError, match="Unknown scan method"):
            scan_ports(host, ports=[80], method="invalid")

    def test_host_ports_sorted(self):
        returns = {22: 0, 80: 0, 443: 0}
        mock_sock = MagicMock()
        mock_sock.connect_ex.side_effect = lambda x: returns.get(x[1], 111)
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        host = Host(ip="127.0.0.1")
        with patch("netsentry.core.port_scanner.socket.socket", return_value=mock_sock):
            scan_ports(host, ports=[443, 22, 80], method="connect", timeout=0.1)
        ports = [p.port for p in host.ports]
        assert ports == sorted(ports)
