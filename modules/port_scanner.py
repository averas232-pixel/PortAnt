"""
modules/port_scanner.py — Escáner de puertos TCP asíncrono.
Usa asyncio puro con sockets, sin dependencia de nmap.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime

from config import COMMON_PORTS, MAX_PORT_CONCURRENCY, TIMEOUT_PORT
from utils.logger import get_logger

log = get_logger(__name__)


# ── Dataclass de resultado ────────────────────────────────────────────────────
@dataclass
class PortResult:
    port:    int
    service: str
    state:   str          # "open" | "closed" | "filtered"
    banner:  str | None = field(default=None)

    def __str__(self) -> str:
        banner_str = f"  banner: {self.banner}" if self.banner else ""
        return f"{self.port:>5}/tcp  {self.state:<10} {self.service}{banner_str}"


# ── Grabber de banner (intento best-effort) ───────────────────────────────────
async def _grab_banner(
    host: str,
    port: int,
    timeout: float = 2.0,
) -> str | None:
    """
    Intenta leer hasta 256 bytes del puerto abierto para identificar el servicio.
    Retorna None si no hay respuesta o el puerto no envía banner.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        # Algunos servicios esperan input antes de responder
        writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
        await writer.drain()

        data = await asyncio.wait_for(reader.read(256), timeout=1.5)
        writer.close()
        await writer.wait_closed()

        banner = data.decode(errors="ignore").strip()
        # Limpiar caracteres no imprimibles
        banner = " ".join(banner.splitlines()[:2])
        return banner[:120] if banner else None

    except Exception:
        return None


# ── Probe de un puerto individual ─────────────────────────────────────────────
async def _probe_port(
    host:      str,
    port:      int,
    semaphore: asyncio.Semaphore,
    grab_banners: bool = False,
) -> PortResult:
    """
    Intenta conectar a host:port dentro del semáforo de concurrencia.
    Distingue entre 'closed' (rechazo activo) y 'filtered' (timeout).
    """
    service = COMMON_PORTS.get(port, "unknown")

    async with semaphore:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=TIMEOUT_PORT,
            )
            writer.close()
            await writer.wait_closed()

            banner = None
            if grab_banners:
                banner = await _grab_banner(host, port)

            log.debug(f"[green]{port}/tcp open ({service})[/]")
            return PortResult(port=port, service=service, state="open", banner=banner)

        except asyncio.TimeoutError:
            return PortResult(port=port, service=service, state="filtered")

        except ConnectionRefusedError:
            return PortResult(port=port, service=service, state="closed")

        except OSError:
            # Host inalcanzable, red caída, etc.
            return PortResult(port=port, service=service, state="filtered")


# ── Función pública principal ─────────────────────────────────────────────────
async def scan(
    host:         str,
    ports:        list[int] | None = None,
    grab_banners: bool = False,
) -> list[PortResult]:
    """
    Escanea una lista de puertos en el host dado de forma concurrente.

    Args:
        host:         IP o dominio ya resuelto.
        ports:        Lista de puertos a escanear. None = COMMON_PORTS.
        grab_banners: Si True, intenta leer el banner de puertos abiertos.

    Returns:
        Lista de PortResult ordenada por número de puerto.
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    log.info(f"Iniciando port scan → [cyan]{host}[/] ({len(ports)} puertos)")
    start = datetime.now()

    semaphore = asyncio.Semaphore(MAX_PORT_CONCURRENCY)
    tasks = [
        _probe_port(host, port, semaphore, grab_banners)
        for port in ports
    ]

    results: list[PortResult] = await asyncio.gather(*tasks)
    results.sort(key=lambda r: r.port)

    elapsed = (datetime.now() - start).total_seconds()
    open_count = sum(1 for r in results if r.state == "open")

    log.info(
        f"Scan completado en [yellow]{elapsed:.2f}s[/] — "
        f"[green]{open_count} abiertos[/] / {len(results)} escaneados"
    )

    return results