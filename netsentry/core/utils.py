"""Shared utility functions for NetSentry."""

import ipaddress
import os
from typing import Union

CONFIG = {
    "max_range_hosts": 65536,
}


def validate_target(target: str) -> list[str]:
    """Parse a target string into a list of IP addresses.

    Accepts a single IP, a CIDR network, or a dash range (e.g. 192.168.1.1-50).

    Args:
        target: IP address, CIDR notation, or dash-range string.

    Returns:
        List of IP address strings to scan.

    Raises:
        ValueError: If the target format is invalid or the range is too large.
    """
    target = target.strip()

    # Dash range: 192.168.1.1-50 or 192.168.1.1-192.168.1.50
    if "-" in target and "/" not in target:
        parts = target.split("-")
        if len(parts) != 2:
            raise ValueError(f"Invalid range format: {target}")

        start_ip_str = parts[0].strip()
        end_part = parts[1].strip()

        try:
            start_ip = ipaddress.IPv4Address(start_ip_str)
        except ipaddress.AddressValueError:
            raise ValueError(f"Invalid start IP in range: {start_ip_str}")

        # End part can be a full IP or just the last octet
        if "." in end_part:
            try:
                end_ip = ipaddress.IPv4Address(end_part)
            except ipaddress.AddressValueError:
                raise ValueError(f"Invalid end IP in range: {end_part}")
        else:
            try:
                last_octet = int(end_part)
            except ValueError:
                raise ValueError(f"Invalid end octet in range: {end_part}")
            base = ".".join(start_ip_str.split(".")[:3])
            try:
                end_ip = ipaddress.IPv4Address(f"{base}.{last_octet}")
            except ipaddress.AddressValueError:
                raise ValueError(f"Invalid end IP constructed: {base}.{last_octet}")

        if int(end_ip) < int(start_ip):
            raise ValueError(f"End IP {end_ip} is before start IP {start_ip}")

        count = int(end_ip) - int(start_ip) + 1
        if count > CONFIG["max_range_hosts"]:
            raise ValueError(f"Range too large: {count} hosts (max {CONFIG['max_range_hosts']})")

        return [str(ipaddress.IPv4Address(int(start_ip) + i)) for i in range(count)]

    # CIDR notation
    if "/" in target:
        try:
            network = ipaddress.IPv4Network(target, strict=False)
        except (ipaddress.AddressValueError, ValueError):
            raise ValueError(f"Invalid CIDR notation: {target}")

        hosts = list(network.hosts())
        if not hosts:
            # /32 has no "hosts()" — return the single address
            return [str(network.network_address)]
        return [str(h) for h in hosts]

    # Single IP
    try:
        ip = ipaddress.IPv4Address(target)
        return [str(ip)]
    except ipaddress.AddressValueError:
        raise ValueError(f"Invalid IP address: {target}")


def is_root() -> bool:
    """Check whether the current process has root (or admin) privileges.

    Returns:
        True if running as root/admin, False otherwise.
    """
    try:
        return os.geteuid() == 0
    except AttributeError:
        # Windows — check via ctypes
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
