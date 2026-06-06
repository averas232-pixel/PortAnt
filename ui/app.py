"""
ui/app.py — PortAntApp: clase principal Textual.
Conecta la UI con los módulos de recon y maneja el ciclo de vida del análisis.
"""

import asyncio
from textual.app import App
from textual.binding import Binding

from config import APP_NAME, APP_VERSION
from utils.network import classify_target, normalize_target, TargetType
from modules.port_scanner import scan
from modules.subdomain_enum import enumerate as enum_subdominios
from modules.ssl_analyzer import analyze as analizar_ssl
from modules.cidr_sweep import sweep
from modules.report_generator import ReconReport, generate
from ui.screens.main_screen import MainScreen


class PortAntApp(App):
    """
    Aplicación principal de PortAnt.
    Gestiona el ciclo de vida del análisis y la comunicación entre
    los módulos de recon y la interfaz de usuario.
    """

    TITLE    = f"{APP_NAME} v{APP_VERSION}"
    CSS_PATH = None

    BINDINGS = [
        Binding("r",      "iniciar_analisis", "Escanear", show=True),
        Binding("s",      "detener_analisis", "Detener",  show=True),
        Binding("1",      "tab_resumen",      "Resumen",  show=False),
        Binding("2",      "tab_puertos",      "Puertos",  show=False),
        Binding("3",      "tab_subdominios",  "Subdominios", show=False),
        Binding("4",      "tab_ssl",          "SSL",      show=False),
        Binding("5",      "tab_registro",     "Registro", show=False),
        Binding("ctrl+c", "quit",             "Salir",    show=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._tarea_scan: asyncio.Task | None = None
        self._ejecutando: bool = False
        self._abiertos:   int  = 0
        self._subdominios_count: int = 0
        self._vulnerabilidades:  int = 0

    # ── Ciclo de vida ─────────────────────────────────────────────────────────

    def on_mount(self) -> None:
        """Lanza la pantalla principal al iniciar la app."""
        self.push_screen(MainScreen())

    # ── Eventos de botones ────────────────────────────────────────────────────

    def on_button_pressed(self, event) -> None:
        """
        Intercepta los botones de la barra de control.
        Los botones de tabs son manejados por MainScreen directamente.
        """
        bid = event.button.id
        if bid == "btn-run":
            self.action_iniciar_analisis()
        elif bid == "btn-stop":
            self.action_detener_analisis()

    # ── Acciones de teclado ───────────────────────────────────────────────────

    def action_iniciar_analisis(self) -> None:
        """Inicia el análisis si no hay uno en curso."""
        if self._ejecutando:
            self._notificar("Ya hay un análisis en curso.", "warning")
            return

        screen = self.screen
        try:
            objetivo = screen.query_one("#target-input").value.strip()
        except Exception as exc:
            self._notificar(f"Error leyendo el objetivo: {exc}", "error")
            return

        if not objetivo:
            screen.get_log_panel().log("Ingresa un objetivo antes de escanear.", "warning")
            return

        self._tarea_scan = asyncio.create_task(self._ejecutar_analisis(objetivo))

    def action_detener_analisis(self) -> None:
        """Cancela el análisis en curso."""
        if self._tarea_scan and not self._tarea_scan.done():
            self._tarea_scan.cancel()

        if not self._ejecutando:
            return

        self._ejecutando = False
        screen = self.screen
        screen.get_log_panel().log("Análisis detenido por el usuario.", "warning")
        screen.update_status("detenido")
        screen.reset_progress()
        self._resetear_boton()

    def action_tab_resumen(self)     -> None: self._activar_tab("tab-all")
    def action_tab_puertos(self)     -> None: self._activar_tab("tab-ports")
    def action_tab_subdominios(self) -> None: self._activar_tab("tab-sub")
    def action_tab_ssl(self)         -> None: self._activar_tab("tab-ssl")
    def action_tab_registro(self)    -> None: self._activar_tab("tab-log")

    def _activar_tab(self, tab_id: str) -> None:
        """Simula el click en un tab desde el teclado."""
        try:
            self.screen.query_one(f"#{tab_id}").press()
        except Exception:
            pass

    # ── Helpers de UI ─────────────────────────────────────────────────────────

    def _notificar(self, mensaje: str, severidad: str = "info") -> None:
        """Muestra una notificación flotante de Textual."""
        self.notify(mensaje, severity=severidad, timeout=4)

    def _resetear_boton(self) -> None:
        """Restaura el label del botón de escaneo."""
        try:
            self.screen.query_one("#btn-run").label = "escanear"
        except Exception:
            pass

    def _progreso_modulos(self, completados: int, total: int) -> int:
        """Calcula el porcentaje de progreso según módulos completados."""
        if total == 0:
            return 0
        return int((completados / total) * 95)  # 95% máximo, 100% al terminar

    # ── Pipeline principal ────────────────────────────────────────────────────

    async def _ejecutar_analisis(self, objetivo_raw: str) -> None:
        """
        Orquesta todos los módulos de análisis de forma asíncrona.
        Actualiza la UI en tiempo real con cada resultado parcial.
        """
        screen = self.screen
        log    = screen.get_log_panel()

        # ── Preparar objetivo ─────────────────────────────────────────────────
        objetivo = normalize_target(objetivo_raw)
        tipo     = classify_target(objetivo)

        if tipo == TargetType.INVALID:
            log.log(f"Objetivo no válido: '{objetivo}'", "error")
            self._notificar(f"'{objetivo}' no es un dominio, IP ni rango CIDR válido.", "error")
            return

        # ── Estado inicial de la UI ───────────────────────────────────────────
        self._ejecutando        = True
        self._abiertos          = 0
        self._subdominios_count = 0
        self._vulnerabilidades  = 0

        screen.query_one("#btn-run").label = "analizando..."
        screen.hide_banner()
        screen.get_port_panel().clear()
        screen.get_sub_panel().clear()
        screen.reset_progress()

        panel_ssl = screen.get_ssl_panel()
        if panel_ssl:
            panel_ssl.clear()

        screen.update_status("escaneando")
        log.clear()
        log.log(f"Objetivo: {objetivo}  [{tipo.name}]", "info")
        log.log(f"Tipo detectado: {tipo.name.lower()}", "debug")

        informe = ReconReport(target=objetivo)

        try:
            # ── Rama CIDR ─────────────────────────────────────────────────────
            if tipo == TargetType.CIDR:
                await self._analizar_cidr(objetivo, informe, screen, log)

            # ── Rama dominio / IP ─────────────────────────────────────────────
            else:
                await self._analizar_objetivo(objetivo, tipo, informe, screen, log)

            # ── Generar informe ───────────────────────────────────────────────
            await self._generar_informe(informe, screen, log)

        except asyncio.CancelledError:
            log.log("Análisis interrumpido.", "warning")

        except Exception as exc:
            log.log(f"Error inesperado durante el análisis: {exc}", "error")
            self._notificar(f"Error: {exc}", "error")

        finally:
            self._ejecutando = False
            screen.set_progress(100)
            self._resetear_boton()

    # ── Sub-pipelines ─────────────────────────────────────────────────────────

    async def _analizar_cidr(
        self,
        objetivo: str,
        informe:  ReconReport,
        screen,
        log,
    ) -> None:
        """Ejecuta el barrido CIDR y actualiza los paneles."""
        log.log("Modo barrido CIDR activado.", "info")
        screen.set_progress(10)

        informe.sweep = await sweep(objetivo)
        screen.set_progress(80)

        for resultado_host in informe.sweep:
            informe.ports.extend(resultado_host.open_ports)

        screen.get_port_panel().load(informe.ports)
        self._abiertos = len([p for p in informe.ports if p.state == "open"])

        log.log(
            f"Barrido completado — {len(informe.sweep)} hosts escaneados, "
            f"{self._abiertos} puertos abiertos encontrados.",
            "success",
        )
        screen.update_status(
            "completado",
            open_ports=self._abiertos,
        )

    async def _analizar_objetivo(
        self,
        objetivo: str,
        tipo:     TargetType,
        informe:  ReconReport,
        screen,
        log,
    ) -> None:
        """
        Ejecuta los módulos seleccionados en paralelo sobre un dominio o IP.
        Actualiza cada panel a medida que llegan los resultados.
        """
        modulo_elegido = screen.query_one("#module-select").value

        ejecutar_todo        = modulo_elegido == "all"
        ejecutar_puertos     = modulo_elegido == "ports"   or ejecutar_todo
        ejecutar_subdominios = (modulo_elegido == "sub"    or ejecutar_todo) and tipo == TargetType.DOMAIN
        ejecutar_ssl         = (modulo_elegido == "ssl"    or ejecutar_todo) and tipo in (TargetType.DOMAIN, TargetType.IP)

        # Construir cola de tareas
        tareas: dict[str, object] = {}

        if ejecutar_puertos:
            log.log("Iniciando escaneo de puertos...", "info")
            tareas["puertos"] = scan(objetivo)

        if ejecutar_subdominios:
            log.log("Iniciando enumeración de subdominios...", "info")
            tareas["subdominios"] = enum_subdominios(objetivo)

        if ejecutar_ssl:
            log.log("Iniciando análisis SSL/TLS...", "info")
            tareas["ssl"] = analizar_ssl(objetivo)

        if not tareas:
            log.log("Ningún módulo aplicable para este objetivo.", "warning")
            return

        total_tareas = len(tareas)
        log.log(
            f"{total_tareas} módulo{'s' if total_tareas > 1 else ''} en paralelo — objetivo: {objetivo}",
            "debug",
        )

        screen.set_progress(5)

        # Ejecutar en paralelo — return_exceptions evita que un fallo cancele los demás
        claves    = list(tareas.keys())
        resultados = await asyncio.gather(*tareas.values(), return_exceptions=True)

        completados = 0
        for clave, resultado in zip(claves, resultados):
            completados += 1
            screen.set_progress(self._progreso_modulos(completados, total_tareas))

            # Módulo fallido
            if isinstance(resultado, Exception):
                log.log(f"Módulo '{clave}' falló: {resultado}", "error")
                continue

            # Procesar resultado según módulo
            if clave == "puertos":
                self._procesar_puertos(resultado, informe, screen, log)

            elif clave == "subdominios":
                self._procesar_subdominios(resultado, informe, screen, log)

            elif clave == "ssl":
                self._procesar_ssl(resultado, informe, screen, log)

        screen.update_status(
            "completado",
            open_ports=self._abiertos,
            subs=self._subdominios_count,
            vulns=self._vulnerabilidades,
        )

    # ── Procesadores de resultado ─────────────────────────────────────────────

    def _procesar_puertos(self, resultado, informe, screen, log) -> None:
        informe.ports = resultado
        screen.get_port_panel().load(resultado)
        self._abiertos = len([r for r in resultado if r.state == "open"])
        filtrados      = len([r for r in resultado if r.state == "filtered"])

        log.log(
            f"Escaneo de puertos completado — "
            f"{self._abiertos} abiertos  {filtrados} filtrados  "
            f"{len(resultado) - self._abiertos - filtrados} cerrados",
            "success" if self._abiertos > 0 else "info",
        )

        if self._abiertos > 0:
            for r in resultado:
                if r.state == "open":
                    log.log(f"  {r.port}/tcp  abierto  {r.service}", "success")

    def _procesar_subdominios(self, resultado, informe, screen, log) -> None:
        informe.subdomains = resultado
        screen.get_sub_panel().load(resultado)
        resueltos = len([s for s in resultado if s.ip])
        self._subdominios_count = resueltos

        log.log(
            f"Enumeración completada — "
            f"{len(resultado)} encontrados  {resueltos} resueltos  "
            f"{len(resultado) - resueltos} sin resolver",
            "success" if resueltos > 0 else "info",
        )

    def _procesar_ssl(self, resultado, informe, screen, log) -> None:
        if not resultado:
            log.log("Sin respuesta SSL/TLS en el objetivo.", "warning")
            return

        informe.ssl = resultado
        panel = screen.mount_ssl_panel()
        panel.load(resultado)

        criticos  = sum(1 for sev, _ in resultado.findings if sev == "critical")
        alertas   = sum(1 for sev, _ in resultado.findings if sev == "warn")
        self._vulnerabilidades = criticos

        nivel = "error" if criticos > 0 else "warning" if alertas > 0 else "success"
        log.log(
            f"Análisis SSL completado — "
            f"{criticos} críticos  {alertas} alertas  "
            f"vence en {resultado.expires_in_days} días",
            nivel,
        )

        if criticos > 0:
            for sev, msg in resultado.findings:
                if sev == "critical":
                    log.log(f"  [!!] {msg}", "error")

    # ── Generación de informe ─────────────────────────────────────────────────

    async def _generar_informe(self, informe: ReconReport, screen, log) -> None:
        """Genera el informe en segundo plano y notifica al usuario."""
        fmt = screen.query_one("#format-select").value
        log.log(f"Generando informe en formato {fmt}...", "info")

        try:
            salida = await asyncio.get_event_loop().run_in_executor(
                None, generate, informe, fmt
            )
            log.log(f"Informe guardado: {salida.name}", "success")
            screen.update_status(
                "completado",
                open_ports=self._abiertos,
                subs=self._subdominios_count,
                vulns=self._vulnerabilidades,
                archivo=salida.name,
            )
            self._notificar(f"Informe guardado: {salida.name}", "information")
        except Exception as exc:
            log.log(f"Error al generar el informe: {exc}", "error")