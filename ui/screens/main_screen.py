"""
ui/screens/main_screen.py — Pantalla principal de PortAnt.
Banner ASCII + barra de control + tabs + grid 55/45 + barra de progreso + estado.
"""

from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Header, Footer, Input, Select, Button, Label, ProgressBar
from textual.containers import Horizontal, Vertical
from textual.reactive import reactive

from ui.widgets.log_panel import LogPanel
from ui.widgets.port_panel import PortPanel
from ui.widgets.sub_panel import SubPanel
from ui.widgets.ssl_panel import SSLPanel


MODULOS = [
    ("todos los modulos", "all"),
    ("solo puertos",      "ports"),
    ("solo subdominios",  "sub"),
    ("solo ssl",          "ssl"),
    ("barrido cidr",      "cidr"),
]

FORMATOS = [
    ("markdown", "markdown"),
    ("pdf",      "pdf"),
    ("ambos",    "both"),
]

BANNER = """\
  ██████╗  ██████╗ ██████╗ ████████╗ █████╗ ███╗   ██╗████████╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔══██╗████╗  ██║╚══██╔══╝
  ██████╔╝██║   ██║██████╔╝   ██║   ███████║██╔██╗ ██║   ██║
  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ██╔══██║██║╚████║   ██║
  ██║     ╚██████╔╝██║  ██║   ██║   ██║  ██║██║ ╚███║   ██║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚══╝   ╚═╝"""


class MainScreen(Screen):

    COMPONENT_CLASSES = {"tab--active"}

    DEFAULT_CSS = """
    /* ── Pantalla ── */
    MainScreen { layout: vertical; }

    /* ── Banner ── */
    #banner-box {
        height: 9;
        padding: 1 2;
        background: $surface;
        border-bottom: solid $surface-lighten-2;
    }
    #banner-text {
        color: $primary;
        text-style: bold;
    }
    #banner-sub {
        color: $text-muted;
        padding-left: 2;
    }

    /* ── Barra de control ── */
    #control-bar {
        height: 3;
        padding: 0 1;
        background: $surface;
        border-bottom: solid $surface-lighten-2;
        align: left middle;
    }
    #lbl-objetivo { color: $text-muted; width: 8; }
    #target-input { width: 1fr; margin: 0 1; }
    #module-select { width: 24; margin: 0 1; }
    #format-select { width: 14; margin: 0 1; }

    #btn-run {
        width: 14; margin: 0 1;
        background: $success-darken-2;
        color: $success;
        border: solid $success-darken-1;
    }
    #btn-run:hover  { background: $success-darken-1; }
    #btn-run:focus  { border: solid $success; }

    #btn-stop {
        width: 14; margin: 0 1;
        background: $error-darken-3;
        color: $error-lighten-1;
        border: solid $error-darken-2;
    }
    #btn-stop:hover { background: $error-darken-2; }

    /* ── Tabs ── */
    #tab-bar {
        height: 2;
        background: $surface;
        border-bottom: solid $surface-lighten-2;
        align: left bottom;
        padding: 0 1;
    }
    .tab-btn {
        background: transparent;
        border: none;
        color: $text-muted;
        min-width: 14;
        height: 2;
        padding: 0 2;
    }
    .tab-btn:hover { color: $text; background: transparent; border: none; }
    .tab-btn.activo {
        color: $primary;
        border-bottom: solid $primary;
        text-style: bold;
    }
    #tab-counters {
        dock: right;
        color: $text-muted;
        padding: 0 2;
        align: right middle;
    }

    /* ── Grid principal ── */
    #main-grid { layout: horizontal; height: 1fr; }
    #left-col  { width: 55%; layout: vertical; }
    #right-col { width: 45%; layout: vertical; }

    /* ── Cabeceras de panel ── */
    .panel-header {
        height: 1;
        padding: 0 1;
        background: $surface-darken-1;
        color: $text-muted;
        text-style: bold;
    }

    /* ── Barra de progreso ── */
    #progress-bar {
        height: 1;
        background: $surface-darken-1;
    }
    #progress-bar > Bar {
        color: $primary;
        background: $surface-lighten-1;
    }
    #progress-bar > Bar > .bar--complete { color: $success; }

    /* ── Barra de estado ── */
    #status-bar {
        height: 1;
        padding: 0 1;
        background: $surface-darken-1;
        border-top: solid $surface-lighten-2;
        align: left middle;
    }
    #status-dot   { width: 1; color: $text-muted; }
    #status-label { color: $text-muted; padding: 0 1; }
    #status-right { dock: right; color: $text-muted; }
    """

    # ── Ciclo de vida ──────────────────────────────────────────────────────────
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        # Banner ASCII
        with Vertical(id="banner-box"):
            yield Label(BANNER, id="banner-text", markup=False)
            yield Label(
                "by antony  /  dominios · IPs · rangos CIDR  /  solo para auditorias autorizadas",
                id="banner-sub",
            )

        # Barra de control
        with Horizontal(id="control-bar"):
            yield Label("objetivo", id="lbl-objetivo")
            yield Input(
                placeholder="dominio, IP o rango 192.168.1.0/24",
                id="target-input",
            )
            yield Select(options=MODULOS, value="all",      id="module-select")
            yield Select(options=FORMATOS, value="markdown", id="format-select")
            yield Button("escanear", id="btn-run",  variant="success")
            yield Button("detener",  id="btn-stop", variant="error")

        # Tabs de navegación
        with Horizontal(id="tab-bar"):
            yield Button("resumen [dim]1[/dim]",     id="tab-all",   classes="tab-btn activo")
            yield Button("puertos [dim]2[/dim]",     id="tab-ports", classes="tab-btn")
            yield Button("subdominios [dim]3[/dim]", id="tab-sub",   classes="tab-btn")
            yield Button("ssl [dim]4[/dim]",         id="tab-ssl",   classes="tab-btn")
            yield Button("registro [dim]5[/dim]",    id="tab-log",   classes="tab-btn")
            yield Label(
                "abiertos: [green]0[/green]  subdominios: [cyan]0[/cyan]  vulnerabilidades: [red]0[/red]",
                id="tab-counters",
                markup=True,
            )

        # Grid principal
        with Horizontal(id="main-grid"):
            with Vertical(id="left-col"):
                yield Label(" puertos", classes="panel-header", id="hdr-ports")
                yield PortPanel(id="port-panel")
                yield Label(" subdominios", classes="panel-header", id="hdr-sub")
                yield SubPanel(id="sub-panel")

            with Vertical(id="right-col"):
                yield Label(" registro", classes="panel-header", id="hdr-log")
                yield LogPanel(id="log-panel")

        # Barra de progreso
        yield ProgressBar(total=100, show_eta=False, show_percentage=False, id="progress-bar")

        # Barra de estado
        with Horizontal(id="status-bar"):
            yield Label(".", id="status-dot")
            yield Label("inactivo", id="status-label")
            yield Label("", id="status-right")

        yield Footer()

    # ── Accesos directos ───────────────────────────────────────────────────────
    def get_log_panel(self)  -> LogPanel:  return self.query_one("#log-panel",  LogPanel)
    def get_port_panel(self) -> PortPanel: return self.query_one("#port-panel", PortPanel)
    def get_sub_panel(self)  -> SubPanel:  return self.query_one("#sub-panel",  SubPanel)

    def get_ssl_panel(self) -> SSLPanel | None:
        try:
            return self.query_one("#ssl-panel", SSLPanel)
        except Exception:
            return None

    def mount_ssl_panel(self) -> SSLPanel:
        if (existing := self.get_ssl_panel()):
            return existing
        left  = self.query_one("#left-col", Vertical)
        left.mount(Label(" ssl/tls", classes="panel-header", id="hdr-ssl"))
        left.mount(SSLPanel(id="ssl-panel"))
        return self.get_ssl_panel()

    # ── Ocultar banner al iniciar scan ────────────────────────────────────────
    def hide_banner(self) -> None:
        try:
            self.query_one("#banner-box").display = False
        except Exception:
            pass

    def show_banner(self) -> None:
        try:
            self.query_one("#banner-box").display = True
        except Exception:
            pass

    # ── Progreso ──────────────────────────────────────────────────────────────
    def set_progress(self, value: int) -> None:
        """Avanza la barra de progreso. value entre 0 y 100."""
        bar = self.query_one("#progress-bar", ProgressBar)
        bar.progress = max(0, min(100, value))

    def reset_progress(self) -> None:
        self.query_one("#progress-bar", ProgressBar).progress = 0

    # ── Contadores de tabs ────────────────────────────────────────────────────
    def update_counters(self, abiertos: int = 0, subs: int = 0, vulns: int = 0) -> None:
        self.query_one("#tab-counters", Label).update(
            f"abiertos: [green]{abiertos}[/green]  "
            f"subdominios: [cyan]{subs}[/cyan]  "
            f"vulnerabilidades: [red]{vulns}[/red]"
        )

    # ── Estado inferior ───────────────────────────────────────────────────────
    def update_status(
        self,
        estado:     str,
        open_ports: int = 0,
        subs:       int = 0,
        vulns:      int = 0,
        archivo:    str = "",
    ) -> None:
        colores = {
            "escaneando": "yellow",
            "completado": "green",
            "detenido":   "red",
            "inactivo":   "dim",
            "error":      "bold red",
        }
        color = colores.get(estado, "white")
        self.query_one("#status-label", Label).update(f"[{color}]{estado}[/{color}]")
        self.query_one("#status-right", Label).update(
            f"[dim]{archivo}[/dim]" if archivo else ""
        )
        self.update_counters(open_ports, subs, vulns)

    # ── Tabs ──────────────────────────────────────────────────────────────────
    def on_button_pressed(self, event: Button.Pressed) -> None:
        TAB_IDS = {"tab-all", "tab-ports", "tab-sub", "tab-ssl", "tab-log"}
        if event.button.id not in TAB_IDS:
            return

        # ── Actualizar estilos activos ────────────────────────────────────────
        for btn in self.query(".tab-btn"):
            btn.remove_class("activo")
        event.button.add_class("activo")

        # ── Definir qué paneles y headers son visibles por tab ────────────────
        # Mapeamos explícitamente para evitar bugs de string manipulation
        PANEL_HEADERS: dict[str, list[str]] = {
            "tab-all":   ["port-panel", "sub-panel", "log-panel"],
            "tab-ports": ["port-panel"],
            "tab-sub":   ["sub-panel"],
            "tab-ssl":   ["ssl-panel"],
            "tab-log":   ["log-panel"],
        }
        HEADER_IDS: dict[str, str] = {
            "port-panel": "hdr-ports",
            "sub-panel":  "hdr-sub",
            "ssl-panel":  "hdr-ssl",
            "log-panel":  "hdr-log",
        }

        todos_paneles  = list(HEADER_IDS.keys())
        visibles       = PANEL_HEADERS[event.button.id]
        es_vista_total = event.button.id == "tab-all"

        for pid in todos_paneles:
            mostrar = pid in visibles
            try:
                self.query_one(f"#{pid}").display = mostrar
            except Exception:
                pass
            # Mostrar/ocultar el header correspondiente
            hid = HEADER_IDS.get(pid)
            if hid:
                try:
                    self.query_one(f"#{hid}").display = mostrar
                except Exception:
                    pass

        # ── Ajustar proporciones de columnas ──────────────────────────────────
        if es_vista_total:
            self.query_one("#left-col").styles.width  = "55%"
            self.query_one("#right-col").styles.width = "45%"
        elif "log-panel" in visibles:
            # Solo el log → columna derecha al 100%
            self.query_one("#left-col").styles.width  = "0%"
            self.query_one("#right-col").styles.width = "100%"
        else:
            # Paneles de datos → columna izquierda al 100%
            self.query_one("#left-col").styles.width  = "100%"
            self.query_one("#right-col").styles.width = "0%"

        event.stop()