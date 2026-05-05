"""Port scanning module — TCP SYN, TCP Connect, and UDP methods."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from netsentry.core.host_discovery import Host

CONFIG = {
    "syn_timeout": 1.0,
    "connect_timeout": 1.0,
    "udp_timeout": 2.0,
    "default_threads": 100,
    "syn_flags_syn_ack": 0x12,
    "syn_flags_rst": 0x04,
}

# Top 100 TCP ports ordered by prevalence (source: nmap-services)
TOP_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    194: "irc",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    500: "isakmp",
    512: "exec",
    513: "login",
    514: "shell",
    515: "printer",
    554: "rtsp",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1099: "rmiregistry",
    1194: "openvpn",
    1433: "ms-sql-s",
    1434: "ms-sql-m",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2121: "ccproxy-ftp",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-ssl",
    2379: "etcd",
    2380: "etcd-peer",
    3000: "http-alt",
    3128: "squid",
    3306: "mysql",
    3389: "ms-wbt-server",
    4369: "epmd",
    4444: "krb524",
    4505: "saltstack",
    4506: "saltstack-ret",
    4848: "appserv-http",
    5000: "upnp",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5985: "wsman",
    5986: "wsmans",
    6000: "x11",
    6379: "redis",
    6443: "kubernetes",
    6666: "irc",
    6667: "irc",
    7001: "weblogic",
    7474: "neo4j-http",
    7687: "bolt",
    8000: "http-alt",
    8008: "http",
    8009: "ajp13",
    8080: "http-proxy",
    8081: "http-alt",
    8161: "activemq",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9001: "tor-orport",
    9042: "cassandra",
    9090: "prometheus",
    9092: "kafka",
    9200: "elasticsearch",
    9300: "elasticsearch",
    9999: "abyss",
    10000: "webmin",
    10250: "kubelet",
    11211: "memcache",
    15672: "rabbitmq-mgmt",
    20: "ftp-data",
    69: "tftp",
    79: "finger",
    123: "ntp",
    27017: "mongodb",
    27018: "mongodb-shard",
    50000: "ibm-db2",
    8787: "rserver",
}


@dataclass
class PortResult:
    """Result for a single port probe.

    Attributes:
        port: Port number (1-65535).
        protocol: "tcp" or "udp".
        state: "open", "closed", "filtered", or "open|filtered".
        service: Service name (populated from TOP_PORTS or step 3).
        version: Service version string (populated at step 3).
        banner: Raw banner grabbed from the service (populated at step 3).
    """

    port: int
    protocol: str = "tcp"
    state: str = "closed"
    service: str = ""
    version: str = ""
    banner: str = ""


# ---------------------------------------------------------------------------
# SYN scan
# ---------------------------------------------------------------------------

def _syn_probe(ip: str, port: int, timeout: float) -> PortResult:
    """Send a single TCP SYN packet and classify the response.

    Args:
        ip: Target IP address.
        port: Target port number.
        timeout: Seconds to wait for a reply.

    Returns:
        PortResult with state set to open, closed, or filtered.
    """
    try:
        from scapy.all import IP, TCP, sr1  # type: ignore
    except ImportError:
        raise RuntimeError("scapy is required for SYN scan. Install it with: pip install scapy")

    service = TOP_PORTS.get(port, "")
    pkt = IP(dst=ip) / TCP(dport=port, flags="S")
    reply = sr1(pkt, timeout=timeout, verbose=False)

    if reply is None:
        return PortResult(port=port, state="filtered", service=service)

    if reply.haslayer(TCP):
        flags = int(reply.getlayer(TCP).flags)
        if flags & CONFIG["syn_flags_syn_ack"] == CONFIG["syn_flags_syn_ack"]:
            # Send RST to cleanly abort the half-open connection
            try:
                from scapy.all import send  # type: ignore
                send(
                    IP(dst=ip) / TCP(dport=port, flags="R", seq=reply.getlayer(TCP).ack),
                    verbose=False,
                )
            except Exception:
                pass
            return PortResult(port=port, state="open", service=service)
        if flags & CONFIG["syn_flags_rst"]:
            return PortResult(port=port, state="closed", service=service)

    # ICMP unreachable or any other layer → filtered
    return PortResult(port=port, state="filtered", service=service)


def syn_scan(ip: str, ports: list[int], timeout: float = CONFIG["syn_timeout"]) -> list[PortResult]:
    """Scan ports using TCP SYN (half-open) packets.

    Requires root or raw socket privileges. Uses a thread pool to send
    probes in parallel for performance.

    Args:
        ip: Target IPv4 address string.
        ports: List of port numbers to probe.
        timeout: Per-probe timeout in seconds.

    Returns:
        Sorted list of PortResult objects.

    Raises:
        RuntimeError: If scapy is not installed.
    """
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=CONFIG["default_threads"]) as executor:
        futures = {executor.submit(_syn_probe, ip, port, timeout): port for port in ports}
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


# ---------------------------------------------------------------------------
# Connect scan
# ---------------------------------------------------------------------------

def _connect_probe(ip: str, port: int, timeout: float) -> PortResult:
    """Attempt a full TCP connection to classify a port.

    Args:
        ip: Target IPv4 address string.
        port: Target port number.
        timeout: Connection timeout in seconds.

    Returns:
        PortResult with state set to open, closed, or filtered.
    """
    service = TOP_PORTS.get(port, "")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            err = sock.connect_ex((ip, port))
            state = "open" if err == 0 else "closed"
            return PortResult(port=port, state=state, service=service)
    except socket.timeout:
        return PortResult(port=port, state="filtered", service=service)
    except OSError:
        return PortResult(port=port, state="filtered", service=service)


def connect_scan(
    ip: str, ports: list[int], timeout: float = CONFIG["connect_timeout"]
) -> list[PortResult]:
    """Scan ports using full TCP three-way handshakes.

    Does not require root. Slower than SYN scan but more compatible.

    Args:
        ip: Target IPv4 address string.
        ports: List of port numbers to probe.
        timeout: Per-probe timeout in seconds.

    Returns:
        Sorted list of PortResult objects.
    """
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=CONFIG["default_threads"]) as executor:
        futures = {executor.submit(_connect_probe, ip, port, timeout): port for port in ports}
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


# ---------------------------------------------------------------------------
# UDP scan
# ---------------------------------------------------------------------------

def _udp_probe(ip: str, port: int, timeout: float) -> PortResult:
    """Send a UDP datagram and classify the response.

    Args:
        ip: Target IPv4 address string.
        port: Target UDP port number.
        timeout: Seconds to wait for a reply.

    Returns:
        PortResult with protocol="udp" and appropriate state.
    """
    try:
        from scapy.all import ICMP, IP, UDP, sr1  # type: ignore
    except ImportError:
        raise RuntimeError("scapy is required for UDP scan. Install it with: pip install scapy")

    service = TOP_PORTS.get(port, "")
    pkt = IP(dst=ip) / UDP(dport=port)
    reply = sr1(pkt, timeout=timeout, verbose=False)

    if reply is None:
        return PortResult(port=port, protocol="udp", state="open|filtered", service=service)

    if reply.haslayer(UDP):
        return PortResult(port=port, protocol="udp", state="open", service=service)

    if reply.haslayer(ICMP):
        icmp_type = reply.getlayer(ICMP).type
        icmp_code = reply.getlayer(ICMP).code
        if icmp_type == 3 and icmp_code == 3:  # Port unreachable → closed
            return PortResult(port=port, protocol="udp", state="closed", service=service)
        return PortResult(port=port, protocol="udp", state="filtered", service=service)

    return PortResult(port=port, protocol="udp", state="open|filtered", service=service)


def udp_scan(
    ip: str, ports: list[int], timeout: float = CONFIG["udp_timeout"]
) -> list[PortResult]:
    """Scan ports using UDP probes.

    Requires root / raw socket privileges.

    Args:
        ip: Target IPv4 address string.
        ports: List of UDP port numbers to probe.
        timeout: Per-probe timeout in seconds.

    Returns:
        Sorted list of PortResult objects.

    Raises:
        RuntimeError: If scapy is not installed.
    """
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=CONFIG["default_threads"]) as executor:
        futures = {executor.submit(_udp_probe, ip, port, timeout): port for port in ports}
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def scan_ports(
    host: Host,
    ports: list[int],
    method: str = "syn",
    threads: int = CONFIG["default_threads"],
    timeout: float = CONFIG["connect_timeout"],
) -> Host:
    """Scan the given ports on a host and update host.ports in place.

    Args:
        host: Host object to scan. Updated in place with PortResult list.
        ports: List of port numbers to scan.
        method: "syn", "connect", or "udp".
        threads: Number of concurrent threads (unused for syn, which uses its own pool).
        timeout: Per-probe timeout in seconds.

    Returns:
        The same Host object with the ports field populated.

    Raises:
        ValueError: If the method is not recognized.
        RuntimeError: If scapy is required but unavailable.
    """
    if method == "syn":
        results = syn_scan(host.ip, ports, timeout=timeout)
    elif method == "connect":
        results = connect_scan(host.ip, ports, timeout=timeout)
    elif method == "udp":
        results = udp_scan(host.ip, ports, timeout=timeout)
    else:
        raise ValueError(f"Unknown scan method: {method!r}. Choose 'syn', 'connect', or 'udp'.")

    host.ports = results
    return host
