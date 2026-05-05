"""Host discovery module — ARP, ICMP, and TCP ping methods."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

CONFIG = {
    "arp_timeout": 3.0,
    "icmp_timeout": 2.0,
    "tcp_ping_port": 80,
    "tcp_ping_timeout": 2.0,
    "discovery_threads": 50,
}


@dataclass
class Host:
    """Represents a discovered network host.

    Attributes:
        ip: IPv4 address string.
        mac: MAC address string, if known.
        hostname: Resolved hostname, if available.
        is_up: Whether the host responded to discovery probes.
        discovery_method: Method used to confirm the host is up.
        ports: List of PortResult objects (populated at step 2).
        os_guess: OS fingerprint guess (populated at step 4).
    """

    ip: str
    mac: str | None = None
    hostname: str | None = None
    is_up: bool = True
    discovery_method: str = ""
    ports: list = field(default_factory=list)
    os_guess: str | None = None


def _resolve_hostname(ip: str) -> str | None:
    """Attempt a reverse DNS lookup for the given IP.

    Args:
        ip: IPv4 address string.

    Returns:
        Hostname string or None if resolution fails.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


def arp_scan(network: str, timeout: float = CONFIG["arp_timeout"]) -> list[Host]:
    """Discover hosts on the local network using ARP requests.

    Sends ARP who-has packets to every host in the network and collects replies.
    Requires root / raw socket privileges.

    Args:
        network: CIDR network string (e.g. "192.168.1.0/24").
        timeout: Seconds to wait for ARP replies.

    Returns:
        List of Host objects for each host that replied.
    """
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except ImportError:
        raise RuntimeError("scapy is required for ARP scanning. Install it with: pip install scapy")

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    answered, _ = srp(packet, timeout=timeout, verbose=False)

    hosts: list[Host] = []
    for sent, received in answered:
        ip = received.psrc
        mac = received.hwsrc
        hostname = _resolve_hostname(ip)
        hosts.append(Host(ip=ip, mac=mac, hostname=hostname, discovery_method="arp"))

    return hosts


def icmp_scan(targets: list[str], timeout: float = CONFIG["icmp_timeout"]) -> list[Host]:
    """Discover hosts by sending ICMP Echo Request packets.

    Args:
        targets: List of IPv4 address strings to probe.
        timeout: Seconds to wait for each ICMP reply.

    Returns:
        List of Host objects for each host that replied.
    """
    try:
        from scapy.all import ICMP, IP, sr1  # type: ignore
    except ImportError:
        raise RuntimeError("scapy is required for ICMP scanning. Install it with: pip install scapy")

    def _probe(ip: str) -> Host | None:
        packet = IP(dst=ip) / ICMP()
        reply = sr1(packet, timeout=timeout, verbose=False)
        if reply is not None:
            hostname = _resolve_hostname(ip)
            return Host(ip=ip, hostname=hostname, discovery_method="icmp")
        return None

    hosts: list[Host] = []
    with ThreadPoolExecutor(max_workers=CONFIG["discovery_threads"]) as executor:
        futures = {executor.submit(_probe, ip): ip for ip in targets}
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                hosts.append(result)

    hosts.sort(key=lambda h: list(map(int, h.ip.split("."))))
    return hosts


def tcp_ping(
    targets: list[str],
    port: int = CONFIG["tcp_ping_port"],
    timeout: float = CONFIG["tcp_ping_timeout"],
) -> list[Host]:
    """Discover hosts by sending TCP SYN packets to a common port.

    Useful for hosts that block ICMP echo requests. Uses scapy to send
    a SYN and detects hosts that reply with SYN-ACK or RST.

    Args:
        targets: List of IPv4 address strings to probe.
        port: Destination TCP port (default 80).
        timeout: Seconds to wait for each reply.

    Returns:
        List of Host objects for each host that replied (even with RST).
    """
    try:
        from scapy.all import IP, TCP, sr1  # type: ignore
    except ImportError:
        raise RuntimeError("scapy is required for TCP ping. Install it with: pip install scapy")

    def _probe(ip: str) -> Host | None:
        packet = IP(dst=ip) / TCP(dport=port, flags="S")
        reply = sr1(packet, timeout=timeout, verbose=False)
        if reply is not None and reply.haslayer(TCP):
            hostname = _resolve_hostname(ip)
            return Host(ip=ip, hostname=hostname, discovery_method="tcp_ping")
        return None

    hosts: list[Host] = []
    with ThreadPoolExecutor(max_workers=CONFIG["discovery_threads"]) as executor:
        futures = {executor.submit(_probe, ip): ip for ip in targets}
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                hosts.append(result)

    hosts.sort(key=lambda h: list(map(int, h.ip.split("."))))
    return hosts


def _is_local_network(targets: list[str]) -> bool:
    """Determine whether all targets belong to a private (RFC-1918) network.

    Args:
        targets: List of IPv4 address strings.

    Returns:
        True if all targets are private addresses.
    """
    if not targets:
        return False
    return all(ipaddress.IPv4Address(ip).is_private for ip in targets)


def discover_hosts(target: str, method: str = "auto") -> list[Host]:
    """Discover live hosts for the given target using the best available method.

    Chooses ARP for local networks (fast, no ICMP required), and falls back
    to ICMP + TCP ping for remote or non-local targets.

    Args:
        target: IP, CIDR, or dash-range string.
        method: "auto", "arp", "icmp", or "tcp". "auto" picks the best method.

    Returns:
        List of Host objects that are up.

    Raises:
        ValueError: If the target or method is invalid.
        RuntimeError: If scapy is not installed.
    """
    from netsentry.core.utils import is_root, validate_target

    targets = validate_target(target)

    if method == "arp" or (method == "auto" and _is_local_network(targets) and is_root()):
        # For ARP we pass the original target string (CIDR) directly to scapy
        # so it can build the correct broadcast packet.
        if "/" in target:
            network_str = target
        else:
            # Single host or range — use /32 for each, but ARP individual hosts
            network_str = target if "/" in target else f"{targets[0]}/32" if len(targets) == 1 else target
        try:
            return arp_scan(network_str)
        except Exception:
            # Fall through to ICMP if ARP fails
            pass

    if method == "tcp":
        return tcp_ping(targets)

    if method == "icmp":
        return icmp_scan(targets)

    # auto: try ICMP first, supplement with TCP ping for non-responding hosts
    icmp_hosts = icmp_scan(targets)
    found_ips = {h.ip for h in icmp_hosts}
    remaining = [ip for ip in targets if ip not in found_ips]

    tcp_hosts: list[Host] = []
    if remaining:
        tcp_hosts = tcp_ping(remaining)

    all_hosts = icmp_hosts + tcp_hosts
    all_hosts.sort(key=lambda h: list(map(int, h.ip.split("."))))
    return all_hosts
