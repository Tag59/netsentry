"""CLI argument parsing for NetSentry."""

import argparse
import sys

from netsentry import __version__


def parse_ports(port_str: str) -> list[int]:
    """Parse a port specification string into a sorted list of port numbers.

    Accepts comma-separated ports, ranges with a dash, or a mix of both.
    Example: "22,80,443", "1-1024", "22,80,1000-2000".

    Args:
        port_str: Port specification string.

    Returns:
        Sorted list of unique port integers.

    Raises:
        argparse.ArgumentTypeError: If the format is invalid or ports are out of range.
    """
    ports: set[int] = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2:
                raise argparse.ArgumentTypeError(f"Invalid port range: {part}")
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError:
                raise argparse.ArgumentTypeError(f"Non-numeric port in range: {part}")
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise argparse.ArgumentTypeError(f"Port out of range (1-65535): {part}")
            if start > end:
                raise argparse.ArgumentTypeError(f"Start port > end port: {part}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise argparse.ArgumentTypeError(f"Non-numeric port: {part}")
            if not (1 <= port <= 65535):
                raise argparse.ArgumentTypeError(f"Port out of range (1-65535): {port}")
            ports.add(port)
    return sorted(ports)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for NetSentry.

    Args:
        argv: Argument list (defaults to sys.argv[1:]).

    Returns:
        Parsed Namespace object with all scan options.
    """
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="NetSentry — Network security scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python -m netsentry 192.168.1.0/24 -sn\n"
            "  sudo python -m netsentry 192.168.1.1 -sV --top-ports 100\n"
            "  python -m netsentry 192.168.1.1 -sT -p 22,80,443\n"
        ),
    )

    parser.add_argument("target", help="IP address, CIDR, or dash-range (e.g. 192.168.1.0/24)")
    parser.add_argument("--version", action="version", version=f"NetSentry {__version__}")

    # Discovery
    parser.add_argument("-sn", dest="discovery_only", action="store_true",
                        help="Host discovery only — no port scan")

    # Port selection
    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument("-p", dest="ports", metavar="PORTS",
                            help="Ports to scan (e.g. 22,80,443 or 1-1024)")
    port_group.add_argument("--top-ports", dest="top_ports", type=int, metavar="N",
                            help="Scan the N most common ports")

    # Scan type
    scan_type = parser.add_mutually_exclusive_group()
    scan_type.add_argument("-sS", dest="scan_type", action="store_const", const="syn",
                           help="TCP SYN scan (default, requires root)")
    scan_type.add_argument("-sT", dest="scan_type", action="store_const", const="connect",
                           help="TCP Connect scan (no root required)")
    scan_type.add_argument("-sU", dest="scan_type", action="store_const", const="udp",
                           help="UDP scan")

    # Detection flags
    parser.add_argument("-sV", dest="service_detection", action="store_true",
                        help="Enable service and version detection")
    parser.add_argument("-O", dest="os_detection", action="store_true",
                        help="Enable OS fingerprinting")

    # Performance
    parser.add_argument("--timeout", dest="timeout", type=float, default=2.0, metavar="SECONDS",
                        help="Per-request timeout in seconds (default: 2)")
    parser.add_argument("--threads", dest="threads", type=int, default=100, metavar="N",
                        help="Number of concurrent threads (default: 100)")

    # Output
    parser.add_argument("-oJ", dest="output_json", metavar="FILE",
                        help="Write results to a JSON file")
    parser.add_argument("-oH", dest="output_html", metavar="FILE",
                        help="Write results to an HTML report")
    parser.add_argument("-v", dest="verbose", action="store_true",
                        help="Verbose output")
    parser.add_argument("--no-color", dest="no_color", action="store_true",
                        help="Disable colored terminal output")

    # Discovery method (hidden, for debugging)
    parser.add_argument("--discovery-method", dest="discovery_method", default="auto",
                        choices=["auto", "arp", "icmp", "tcp"],
                        help=argparse.SUPPRESS)

    args = parser.parse_args(argv)

    # Default scan type
    if args.scan_type is None:
        args.scan_type = "syn"

    # Parse ports string into list if provided
    if args.ports:
        try:
            args.ports = parse_ports(args.ports)
        except argparse.ArgumentTypeError as e:
            parser.error(str(e))

    return args
