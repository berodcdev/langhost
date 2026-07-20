"""Beautiful rich-formatted help renderer for the langhost CLI.

Replaces click's plain --help with a colored, sectioned layout that includes
a banner, grouped options, and a panel of real-world usage examples.
"""

from __future__ import annotations

from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from langhost import __version__

USAGE = (
    "[bold cyan]langhost[/] [dim][OPTIONS][/]\n       [bold cyan]langhost[/] [dim]COMMAND --help[/]"
)

EXAMPLES = """[bold green]# 1. Auto-detect interface & CIDR, full recon (needs root)[/]
[bold magenta]sudo langhost[/]

[bold green]# 2. Aggressive: ICMP echo + active SSDP M-SEARCH[/]
[bold magenta]sudo langhost[/] [cyan]-i eth0 --aggressive[/]

[bold green]# 3. Stealth/ninja: nmap T1 + decoys + MAC spoofing (IDS evasion)[/]
[bold magenta]sudo langhost[/] [cyan]--stealth --ports 1-1000[/]

[bold green]# 4. Idle scan via a zombie host[/]
[bold magenta]sudo langhost[/] [cyan]--stealth-zombie 10.0.0.5:80[/]

[bold green]# 5. Red-team full pipeline: stealth + enum + CVE + export to Metasploit[/]
[bold magenta]sudo langhost[/] [cyan]--stealth --enum-attacks --cve-lookup \\
       --export metasploit --output-file recon.rc[/]
[bold magenta]msfconsole[/] [cyan]-r recon.rc[/]

[bold green]# 6. Import results into Metasploit via Nmap XML[/]
[bold magenta]sudo langhost[/] [cyan]--export nmap-xml --output-file scan.xml[/]
[bold magenta]msf6 >[/] [cyan]db_import --type nmap scan.xml[/]

[bold green]# 7. Discovery + fingerprint only (no root needed)[/]
[bold magenta]langhost[/] [cyan]--no-scan --timeout 8[/]

[bold green]# 8. JSON export for pipelines / SIEM[/]
[bold magenta]sudo langhost[/] [cyan]--export json --output-file hosts.json[/]

[bold green]# 9. Demo mode: render a synthetic network for screenshots/GIFs[/]
[bold magenta]langhost[/] [cyan]--demo[/]"""

# (section_title, color, [(flag, help), ...])
OPTION_GROUPS: list[tuple[str, str, list[tuple[str, str]]]] = [
    (
        "Network targeting",
        "cyan",
        [
            ("-i, --interface", "Network interface (default: auto-detect)."),
            ("-c, --cidr", "Target CIDR (default: interface's network)."),
            ("-p, --ports", "Port range for TCP scan.  [default: 1-1024]"),
            ("-t, --threads", "Concurrent scanners.  [default: 10]"),
            ("--timeout", "Seconds for passive mDNS/UPnP listening.  [default: 5]"),
        ],
    ),
    (
        "Discovery & stealth",
        "magenta",
        [
            ("--aggressive", "ICMP echo + active SSDP M-SEARCH (noisy). Default: passive."),
            ("--no-scan", "Skip port scan (discovery + fingerprint only)."),
            (
                "--stealth",
                "Ninja mode: nmap T1, fragmentation, decoys, MAC spoofing. "
                "Disables rustscan. Slower by design.",
            ),
            (
                "--stealth-zombie",
                "Idle host (IP:port) for nmap -sI idle scan. Implies --stealth.",
            ),
        ],
    ),
    (
        "Offensive enumeration",
        "bright_red",
        [
            (
                "--enum-attacks",
                "SMB null sessions, anonymous FTP, AD Domain Controller detection.",
            ),
            (
                "--cve-lookup",
                "Correlate CVEs from service versions (searchsploit + NVD).",
            ),
        ],
    ),
    (
        "Output & export",
        "green",
        [
            (
                "--export",
                "Format: \\[json|csv|metasploit|nmap-xml]. Specialized for red team tooling.",
            ),
            ("--output-file", "Path for exported results."),
            ("--quiet", "Suppress non-essential output."),
        ],
    ),
    (
        "Meta",
        "dim",
        [
            (
                "--demo",
                "Render a synthetic demo network (no real scan). Great for GIFs/screenshots.",
            ),
            ("--version", "Show the version and exit."),
            ("-h, --help", "Show this message and exit."),
        ],
    ),
]


def _build_options_table() -> Table:
    table = Table.grid(padding=(0, 2, 0, 2), expand=False)
    table.add_column(style="bold", no_wrap=True)  # flag column
    table.add_column(overflow="fold")  # help column
    for title, color, opts in OPTION_GROUPS:
        table.add_row(
            Text(f"  {title}", style=f"bold {color}"),
            "",
            end_section=True,
        )
        for flag, help_text in opts:
            table.add_row(f"    {flag}", Text.from_markup(help_text))
    return table


def print_help(console: Console | None = None) -> None:
    c = console or Console()
    # Banner
    from langhost.render.console import print_banner

    print_banner()

    # Usage
    c.print(
        Panel(Text.from_markup(USAGE), title="[bold]USAGE[/]", border_style="cyan", padding=(0, 2))
    )

    # Options grouped
    c.print(
        Panel(
            _build_options_table(),
            title="[bold]OPTIONS[/]",
            border_style="bright_magenta",
            padding=(1, 1),
        )
    )

    # Examples
    c.print(
        Panel(
            Text.from_markup(EXAMPLES),
            title="[bold]EXAMPLES[/]",
            border_style="green",
            padding=(1, 2),
            subtitle=f"langhost v{__version__}",
        )
    )

    # Footer tip
    c.print(
        Align.center(
            Text.from_markup(
                "[dim]ARP L2 + MAC spoofing require root. "
                "Without sudo, langhost falls back to TCP-only discovery.[/]"
            ),
            vertical="middle",
        )
    )


__all__ = ["print_help"]
