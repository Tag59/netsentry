"""NetSentry entry point."""

import time

from netsentry.cli import parse_args
from netsentry.core.host_discovery import discover_hosts
from netsentry.core.port_scanner import TOP_PORTS, scan_ports
from netsentry.output.console import (
    print_banner,
    print_elapsed,
    print_host_discovery,
    print_scan_results,
    print_scan_start,
)


def _resolve_ports(args) -> list[int]:
    """Return the list of ports to scan based on CLI arguments.

    Args:
        args: Parsed CLI namespace.

    Returns:
        Sorted list of port integers.
    """
    if args.ports:
        return args.ports
    if args.top_ports:
        return list(TOP_PORTS.keys())[: args.top_ports]
    return list(TOP_PORTS.keys())


def main() -> None:
    """Run NetSentry with the provided CLI arguments."""
    args = parse_args()
    no_color = getattr(args, "no_color", False)

    print_banner(no_color=no_color)
    print_scan_start(args.target, args, no_color=no_color)

    start = time.monotonic()

    hosts = discover_hosts(args.target, method=args.discovery_method)
    print_host_discovery(hosts, no_color=no_color)

    if args.discovery_only or not hosts:
        print_elapsed(time.monotonic() - start, no_color=no_color)
        return

    ports = _resolve_ports(args)
    for host in hosts:
        scan_ports(host, ports=ports, method=args.scan_type, threads=args.threads, timeout=args.timeout)

    print_scan_results(hosts, no_color=no_color)
    print_elapsed(time.monotonic() - start, no_color=no_color)


if __name__ == "__main__":
    main()
