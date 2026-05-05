"""Console output module using rich for formatted terminal display."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netsentry import __version__

if TYPE_CHECKING:
    from netsentry.core.host_discovery import Host

_console: Console | None = None


def _get_console(no_color: bool = False) -> Console:
    """Return a shared Console instance, creating it if needed.

    Args:
        no_color: Disable colors when True.

    Returns:
        Rich Console instance.
    """
    global _console
    if _console is None:
        _console = Console(highlight=False, no_color=no_color)
    return _console


def print_banner(no_color: bool = False) -> None:
    """Print the NetSentry ASCII art banner with version info.

    Args:
        no_color: Disable colors when True.
    """
    console = _get_console(no_color)
    ascii_art = (
        "[bold cyan]"
        " _   _      _   ____            _\n"
        "| \\ | | ___| |_/ ___|  ___ _ __ | |_ _ __ _   _\n"
        "|  \\| |/ _ \\ __\\___ \\ / _ \\ '_ \\| __| '__| | | |\n"
        "| |\\  |  __/ |_ ___) |  __/ | | | |_| |  | |_| |\n"
        "|_| \\_|\\___|\\__|____/ \\___|_| |_|\\__|_|   \\__, |\n"
        "                                           |___/[/bold cyan]"
    )
    console.print(ascii_art)
    console.print(
        f"  [bold white]NetSentry v{__version__}[/bold white] "
        "[dim]— Network Security Scanner[/dim]\n"
        "  [dim]Author: Ethan Joets | Educational use only[/dim]\n"
    )


def print_scan_start(target: str, options: argparse.Namespace, no_color: bool = False) -> None:
    """Print a summary of the scan parameters before starting.

    Args:
        target: The scan target string.
        options: Parsed CLI arguments.
        no_color: Disable colors when True.
    """
    console = _get_console(no_color)
    lines = [
        f"[bold]Target:[/bold] {target}",
        f"[bold]Discovery method:[/bold] {getattr(options, 'discovery_method', 'auto')}",
    ]
    if not getattr(options, "discovery_only", False):
        scan_type = getattr(options, "scan_type", "syn")
        lines.append(f"[bold]Scan type:[/bold] {scan_type.upper()}")
        if getattr(options, "ports", None):
            lines.append(f"[bold]Ports:[/bold] {len(options.ports)} port(s) specified")
        elif getattr(options, "top_ports", None):
            lines.append(f"[bold]Ports:[/bold] top {options.top_ports}")
    lines.append(f"[bold]Timeout:[/bold] {getattr(options, 'timeout', 2.0)}s")

    console.print(
        Panel(
            "\n".join(lines),
            title="[bold yellow]Scan Parameters[/bold yellow]",
            expand=False,
        )
    )
    console.print()


def print_host_discovery(hosts: list[Host], no_color: bool = False) -> None:
    """Print a table of discovered hosts.

    Args:
        hosts: List of Host objects from host discovery.
        no_color: Disable colors when True.
    """
    console = _get_console(no_color)

    if not hosts:
        console.print("[yellow]No hosts discovered.[/yellow]\n")
        return

    table = Table(
        title=f"[bold green]Host Discovery — {len(hosts)} host(s) up[/bold green]",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("IP Address", style="cyan", no_wrap=True)
    table.add_column("MAC Address", style="yellow")
    table.add_column("Hostname")
    table.add_column("Method", style="dim")

    for host in hosts:
        table.add_row(
            host.ip,
            host.mac or "—",
            host.hostname or "—",
            host.discovery_method,
        )

    console.print(table)
    console.print()


def print_scan_results(hosts: list[Host], no_color: bool = False) -> None:
    """Print full scan results including open ports for each host.

    Closed ports are not displayed to keep output readable (like nmap).

    Args:
        hosts: List of Host objects with port scan results.
        no_color: Disable colors when True.
    """
    console = _get_console(no_color)

    for host in hosts:
        hostname_str = f" ({host.hostname})" if host.hostname else ""
        title = f"[bold cyan]{host.ip}[/bold cyan]{hostname_str}"
        if host.os_guess:
            title += f"  [dim]OS: {host.os_guess}[/dim]"

        visible = [p for p in host.ports if p.state != "closed"]
        closed_count = sum(1 for p in host.ports if p.state == "closed")

        if not visible:
            msg = "No open or filtered ports found."
            if closed_count:
                msg += f"\n[dim]{closed_count} closed port(s) not shown.[/dim]"
            console.print(Panel(msg, title=title, expand=False))
            console.print()
            continue

        table = Table(show_header=True, header_style="bold magenta", expand=False)
        table.add_column("PORT", style="cyan", no_wrap=True)
        table.add_column("STATE")
        table.add_column("SERVICE")
        table.add_column("VERSION")

        for port_result in sorted(visible, key=lambda p: p.port):
            state_color = {
                "open": "green",
                "filtered": "yellow",
                "open|filtered": "yellow",
            }.get(port_result.state, "white")

            table.add_row(
                f"{port_result.port}/{port_result.protocol}",
                Text(port_result.state, style=state_color),
                port_result.service or "—",
                port_result.version or "—",
            )

        footer = f"[dim]{closed_count} closed port(s) not shown.[/dim]" if closed_count else ""
        console.print(Panel(table, title=title, subtitle=footer, expand=False))
        console.print()


def print_elapsed(seconds: float, no_color: bool = False) -> None:
    """Print the total scan duration.

    Args:
        seconds: Elapsed time in seconds.
        no_color: Disable colors when True.
    """
    _get_console(no_color).print(f"[dim]Scan completed in {seconds:.2f}s[/dim]\n")
