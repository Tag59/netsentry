"""Unit tests for netsentry.core.host_discovery."""

import sys
from types import ModuleType
from unittest.mock import MagicMock, patch

import pytest

from netsentry.core.host_discovery import Host, arp_scan, icmp_scan, tcp_ping


def _make_scapy_mock() -> MagicMock:
    """Build a minimal scapy.all mock so imports inside functions succeed."""
    mock = MagicMock()
    # Make protocol classes constructible and support the / operator
    for cls in ("ARP", "Ether", "ICMP", "IP", "TCP"):
        layer = MagicMock()
        layer.return_value = MagicMock()
        layer.return_value.__truediv__ = lambda self, other: MagicMock()
        setattr(mock, cls, layer)
    return mock


class TestHostDataclass:
    def test_defaults(self):
        h = Host(ip="10.0.0.1")
        assert h.mac is None
        assert h.hostname is None
        assert h.is_up is True
        assert h.discovery_method == ""
        assert h.ports == []
        assert h.os_guess is None

    def test_ports_are_independent(self):
        h1 = Host(ip="10.0.0.1")
        h2 = Host(ip="10.0.0.2")
        h1.ports.append("something")
        assert h2.ports == [], "ports list must not be shared between instances"


class TestArpScan:
    def test_returns_hosts_from_replies(self):
        scapy_mock = _make_scapy_mock()

        received = MagicMock()
        received.psrc = "192.168.1.1"
        received.hwsrc = "aa:bb:cc:dd:ee:ff"
        scapy_mock.srp.return_value = ([(MagicMock(), received)], [])

        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            with patch("netsentry.core.host_discovery._resolve_hostname", return_value=None):
                hosts = arp_scan("192.168.1.0/24", timeout=0.1)

        assert len(hosts) == 1
        assert hosts[0].ip == "192.168.1.1"
        assert hosts[0].mac == "aa:bb:cc:dd:ee:ff"
        assert hosts[0].discovery_method == "arp"

    def test_empty_network(self):
        scapy_mock = _make_scapy_mock()
        scapy_mock.srp.return_value = ([], [])

        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            hosts = arp_scan("10.0.0.0/24", timeout=0.1)

        assert hosts == []


class TestIcmpScan:
    def test_returns_responding_hosts(self):
        scapy_mock = _make_scapy_mock()
        scapy_mock.sr1.return_value = MagicMock()  # non-None = host replied

        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            with patch("netsentry.core.host_discovery._resolve_hostname", return_value="myhost"):
                hosts = icmp_scan(["192.168.1.1"], timeout=0.1)

        assert len(hosts) == 1
        assert hosts[0].ip == "192.168.1.1"
        assert hosts[0].hostname == "myhost"
        assert hosts[0].discovery_method == "icmp"

    def test_no_response(self):
        scapy_mock = _make_scapy_mock()
        scapy_mock.sr1.return_value = None

        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            hosts = icmp_scan(["192.168.1.1"], timeout=0.1)

        assert hosts == []


class TestTcpPing:
    def test_returns_host_on_tcp_reply(self):
        scapy_mock = _make_scapy_mock()
        reply = MagicMock()
        reply.haslayer.return_value = True
        scapy_mock.sr1.return_value = reply

        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            with patch("netsentry.core.host_discovery._resolve_hostname", return_value=None):
                hosts = tcp_ping(["192.168.1.1"], timeout=0.1)

        assert len(hosts) == 1
        assert hosts[0].ip == "192.168.1.1"
        assert hosts[0].discovery_method == "tcp_ping"

    def test_no_tcp_layer_in_reply(self):
        scapy_mock = _make_scapy_mock()
        reply = MagicMock()
        reply.haslayer.return_value = False
        scapy_mock.sr1.return_value = reply

        with patch.dict(sys.modules, {"scapy": scapy_mock, "scapy.all": scapy_mock}):
            hosts = tcp_ping(["192.168.1.1"], timeout=0.1)

        assert hosts == []
