"""
ui/widgets/log_panel.py — Panel de registro en tiempo real.
"""

from datetime import datetime
from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import RichLog
from textual.reactive import reactive
from textual.message import Message


SEV_COLORS = {
    "info":     "bright_blue",
    "success":  "green",
    "warning":  "yellow",
    "error":    "bold red",
    "critical": "bold white on red",
    "debug":    "dim cyan",
}

SEV_PREFIX = {
    "info":     "[bright_blue]>[/bright_blue]",
    "success":  "[green]+[/green]",
    "warning":  "[yellow]![/yellow]",
    "error":    "[bold red]x[/bold red]",
    "critical": "[bold white on red]!![/bold white on red]",
    "debug":    "[dim cyan]~[/dim cyan]",
}


class LogPanel(Widget):

    DEFAULT_CSS = """
    LogPanel {
        height: 1fr;
        border: solid $surface-lighten-2;
        background: $surface;
    }

    LogPanel > RichLog {
        height: 1fr;
        padding: 0 1;
        scrollbar-size: 1 1;
        scrollbar-color: $surface-lighten-3;
    }
    """

    log_count: reactive[int] = reactive(0)

    def compose(self) -> ComposeResult:
        yield RichLog(
            highlight=True,
            markup=True,
            wrap=False,
            id="log-richlog",
        )

    def on_mount(self) -> None:
        self.post_message(self.Ready())
        self._richlog().write(
            f"[dim]{self._ts()}[/dim]  [dim]portant listo — ingresa un objetivo para comenzar[/dim]"
        )

    def log(self, message: str, severity: str = "info") -> None:
        prefix = SEV_PREFIX.get(severity, "[white]>[/white]")
        color  = SEV_COLORS.get(severity, "white")
        self._richlog().write(
            f"[dim]{self._ts()}[/dim]  {prefix} [{color}]{message}[/{color}]"
        )
        self.log_count += 1

    def clear(self) -> None:
        self._richlog().clear()
        self.log_count = 0

    def _richlog(self) -> RichLog:
        return self.query_one("#log-richlog", RichLog)

    @staticmethod
    def _ts() -> str:
        return datetime.now().strftime("%H:%M:%S")

    class Ready(Message):
        pass