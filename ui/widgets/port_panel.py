"""
ui/widgets/port_panel.py — Panel de puertos escaneados.
"""

from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import DataTable
from textual.reactive import reactive

from modules.port_scanner import PortResult

_ESTADO = {
    "open":     ("green",  "abierto"),
    "filtered": ("yellow", "filtrado"),
    "closed":   ("dim",    "cerrado"),
}


class PortPanel(Widget):

    DEFAULT_CSS = """
    PortPanel {
        height: 1fr;
        border: solid $surface-lighten-2;
        background: $surface;
    }

    PortPanel > DataTable {
        height: 1fr;
        scrollbar-size: 1 1;
    }
    """

    open_count: reactive[int] = reactive(0)

    def compose(self) -> ComposeResult:
        table = DataTable(id="port-table", cursor_type="row", show_header=True)
        table.add_columns("estado", "puerto", "servicio", "banner")
        yield table

    def load(self, results: list[PortResult]) -> None:
        table = self.query_one("#port-table", DataTable)
        table.clear()

        visibles = [r for r in results if r.state != "closed"]
        abiertos = [r for r in results if r.state == "open"]

        for r in visibles:
            color, etiqueta = _ESTADO.get(r.state, ("white", r.state))
            table.add_row(
                f"[{color}]{etiqueta}[/{color}]",
                f"[cyan]{r.port}/tcp[/cyan]",
                f"[white]{r.service}[/white]",
                f"[dim]{r.banner or '—'}[/dim]",
                key=str(r.port),
            )

        self.open_count = len(abiertos)

    def clear(self) -> None:
        self.query_one("#port-table", DataTable).clear()
        self.open_count = 0