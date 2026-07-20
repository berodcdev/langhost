"""Rich progress bars for staged scanning."""

from __future__ import annotations

from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)


def host_scan_progress() -> Progress:
    return Progress(
        SpinnerColumn(style="bright_magenta"),
        TextColumn("[bold blue]scanning hosts"),
        BarColumn(bar_width=None),
        MofNCompleteColumn(),
        TextColumn("hosts"),
        TimeElapsedColumn(),
        transient=True,
    )


def stage_progress(label: str) -> Progress:
    return Progress(
        SpinnerColumn(style="cyan"),
        TextColumn(f"[bold cyan]{label}"),
        BarColumn(bar_width=None),
        TimeElapsedColumn(),
        transient=True,
    )
