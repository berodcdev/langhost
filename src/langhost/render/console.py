"""Console wrapper: banner, panels, colored logs."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from langhost import __version__
from langhost.network.interface import is_root

_console = Console()


def console() -> Console:
    return _console


def print_banner() -> None:
    title = Text()
    title.append("langhost", style="bold magenta")
    title.append(f"  v{__version__}", style="dim")
    title.append("\nstealth-first network mapper & asset inventory", style="cyan")

    subtitle_parts = []
    subtitle_parts.append(("mode: ", "dim"))
    subtitle_parts.append(
        (
            "ROOT" if is_root() else "user (TCP-only fallback)",
            "bold red" if not is_root() else "bold green",
        )
    )
    subtitle = Text()
    for txt, style in subtitle_parts:
        subtitle.append(txt, style=style)

    _console.print(
        Panel(Text.assemble(title, "\n", subtitle), border_style="bright_magenta", padding=(1, 2))
    )


def info(msg: str) -> None:
    _console.print(f"[cyan][*][/] {msg}")


def good(msg: str) -> None:
    _console.print(f"[green][+][/] {msg}")


def warn(msg: str) -> None:
    _console.print(f"[yellow][!][/] {msg}")


def err(msg: str) -> None:
    _console.print(f"[red][x][/] {msg}")


def section(title: str) -> None:
    _console.print(Panel(title, border_style="blue", expand=True))


def summary(hosts_count: int, cidr: str, duration: float) -> None:
    msg = Text.assemble(
        ("scan complete — ", "bold"),
        (f"{hosts_count}", "bold green"),
        (" hosts in ", "dim"),
        (cidr, "cyan"),
        (f"  ({duration:.2f}s)", "dim"),
    )
    _console.print(Panel(msg, border_style="green", padding=(0, 2)))
