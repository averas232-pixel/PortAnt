"""
ui/widgets/ssl_panel.py — Panel de análisis SSL/TLS.
"""

from textual.app import ComposeResult
from textual.widget import Widget
from textual.widgets import Static
from textual.reactive import reactive

from modules.ssl_analyzer import SSLResult

_ICONO = {
    "critical": "[bold red][!!][/bold red]",
    "warn":     "[yellow][!][/yellow]",
    "info":     "[bright_blue][*][/bright_blue]",
}

_COLOR = {
    "critical": "bold red",
    "warn":     "yellow",
    "info":     "white",
}


class SSLPanel(Widget):

    DEFAULT_CSS = """
    SSLPanel {
        height: 1fr;
        border: solid $surface-lighten-2;
        background: $surface;
        padding: 0 1;
    }
    """

    crit_count: reactive[int] = reactive(0)

    def compose(self) -> ComposeResult:
        yield Static("", id="ssl-content", markup=True)

    def load(self, result: SSLResult) -> None:
        color_exp = (
            "red"    if result.expires_in_days <= 7  else
            "yellow" if result.expires_in_days <= 30 else
            "green"
        )

        lineas: list[str] = [
            f"[dim]sujeto    [/dim][cyan]{result.subject}[/cyan]",
            f"[dim]emisor    [/dim][white]{result.issuer}[/white]",
            f"[dim]vence     [/dim][{color_exp}]{result.expires_on}  (+{result.expires_in_days}d)[/{color_exp}]",
            f"[dim]protocolos[/dim] [white]{', '.join(result.protocols) if result.protocols else 'n/a'}[/white]",
            "",
            "[dim]─── hallazgos " + "─" * 26 + "[/dim]",
            "",
        ]

        crits = 0
        for sev, msg in result.findings:
            icono = _ICONO.get(sev, "[white][?][/white]")
            color = _COLOR.get(sev, "white")
            lineas.append(f"{icono} [{color}]{msg}[/{color}]")
            if sev == "critical":
                crits += 1

        self.query_one("#ssl-content", Static).update("\n".join(lineas))
        self.crit_count = crits

    def clear(self) -> None:
        self.query_one("#ssl-content", Static).update("")
        self.crit_count = 0