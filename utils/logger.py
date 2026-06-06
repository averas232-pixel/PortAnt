"""
utils/logger.py — Logger centralizado con Rich.
Todos los módulos usan get_logger(__name__) para obtener su instancia.
"""

import logging
from rich.console import Console
from rich.logging import RichHandler
from rich.theme import Theme

# ── Tema de colores por severidad ─────────────────────────────────────────────
_THEME = Theme({
    "logging.level.debug":    "dim cyan",
    "logging.level.info":     "bright_blue",
    "logging.level.warning":  "yellow",
    "logging.level.error":    "bold red",
    "logging.level.critical": "bold white on red",
})

# ── Consola Rich compartida (un solo objeto para todo el proyecto) ─────────────
console = Console(theme=_THEME)

# ── Helpers de color directos (para prints manuales en módulos) ───────────────
def info(msg: str)     -> None: console.print(f"[bright_blue][*][/] {msg}")
def success(msg: str)  -> None: console.print(f"[green][+][/] {msg}")
def warning(msg: str)  -> None: console.print(f"[yellow][!][/] {msg}")
def error(msg: str)    -> None: console.print(f"[bold red][✗][/] {msg}")
def critical(msg: str) -> None: console.print(f"[bold white on red][!!][/] {msg}")
def debug(msg: str)    -> None: console.print(f"[dim cyan][~][/] {msg}")


def get_logger(name: str, level: int = logging.DEBUG) -> logging.Logger:
    """
    Retorna un logger estándar de Python conectado a Rich.

    Uso en cualquier módulo:
        from utils.logger import get_logger
        log = get_logger(__name__)
        log.info("escaneando puertos...")
    """
    logger = logging.getLogger(name)

    if logger.handlers:
        return logger  # evitar duplicar handlers si se llama varias veces

    logger.setLevel(level)

    handler = RichHandler(
        console=console,
        show_time=True,
        show_level=True,
        show_path=False,
        rich_tracebacks=True,
        markup=True,
    )
    handler.setLevel(level)
    logger.addHandler(handler)
    logger.propagate = False

    return logger