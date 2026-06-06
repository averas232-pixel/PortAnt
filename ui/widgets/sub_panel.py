"""
ui/widgets/sub_panel.py — Panel de subdominios encontrados.
"""

from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import DataTable
from textual.reactive import reactive

from modules.subdomain_enum import SubdomainResult


class SubPanel(Widget):

    DEFAULT_CSS = """
    SubPanel {
        height: 1fr;
        border: solid $surface-lighten-2;
        background: $surface;
    }

    SubPanel > DataTable {
        height: 1fr;
        scrollbar-size: 1 1;
    }
    """

    live_count: reactive[int] = reactive(0)

    def compose(self) -> ComposeResult:
        table = DataTable(id="sub-table", cursor_type="row", show_header=True)
        table.add_columns("", "hostname", "ip", "fuente")
        yield table

    def load(self, results: list[SubdomainResult]) -> None:
        table = self.query_one("#sub-table", DataTable)
        table.clear()

        live = 0
        for r in results:
            if r.ip:
                signo  = "[green]+[/green]"
                host   = f"[cyan]{r.hostname}[/cyan]"
                ip     = f"[dim]{r.ip}[/dim]"
                live  += 1
            else:
                signo  = "[dim]-[/dim]"
                host   = f"[dim]{r.hostname}[/dim]"
                ip     = "[dim]nxdomain[/dim]"

            table.add_row(
                signo, host, ip,
                f"[dim]{r.source}[/dim]",
                key=r.hostname,
            )

        self.live_count = live

    def clear(self) -> None:
        self.query_one("#sub-table", DataTable).clear()
        self.live_count = 0