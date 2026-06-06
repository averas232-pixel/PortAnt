"""
modules/cidr_sweep.py — Barrido de rangos CIDR.
Expande el rango en IPs individuales y corre un scan rápido en cada una.

Estrategia de rendimiento:
- Primero hace un ping TCP rápido (timeout 0.3s) para detectar hosts activos.
- Solo los hosts que responden al ping reciben el scan completo de puertos.
- Esto reduce el tiempo de un /24 de ~6 minutos a ~30 segundos.
"""

import asyncio
from dataclasses import dataclass, field

from config import COMMON_PORTS, MAX_CIDR_HOSTS, TIMEOUT_PORT
from modules.port_scanner import scan, PortResult
from utils.network import expand_cidr
from utils.logger import get_logger

log = get_logger(__name__)

# Puertos usados para el ping TCP inicial (los más universalmente abiertos)
_PING_PORTS = [80, 443, 22, 445, 8080]
_PING_TIMEOUT = 0.4   # segundos — agresivo pero suficiente en LAN


# ── Dataclass de resultado ────────────────────────────────────────────────────
@dataclass
class SweepResult:
    ip:         str
    open_ports: list[PortResult] = field(default_factory=list)
    reachable:  bool = True

    def __str__(self) -> str:
        if not self.reachable:
            return f"  {self.ip:<18} unreachable"
        if not self.open_ports:
            return f"  {self.ip:<18} no open ports"
        ports_str = ", ".join(
            f"{r.port}/{r.service}" for r in self.open_ports
        )
        return f"  {self.ip:<18} open: {ports_str}"


# ── Ping TCP: detectar si un host está activo ─────────────────────────────────
async def _tcp_ping(ip: str, semaphore: asyncio.Semaphore) -> bool:
    """
    Intenta conectar a puertos comunes con timeout corto.
    Retorna True si alguno responde — el host está activo.
    No importa si acepta o rechaza: cualquier respuesta indica que existe.
    """
    async with semaphore:
        for port in _PING_PORTS:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=_PING_TIMEOUT,
                )
                writer.close()
                await writer.wait_closed()
                return True
            except asyncio.TimeoutError:
                continue
            except (ConnectionRefusedError, OSError):
                # Rechazo activo = el host existe pero el puerto está cerrado
                return True
        return False


# ── Sweep de una IP individual ────────────────────────────────────────────────
async def _sweep_host(
    ip:        str,
    ports:     list[int],
    semaphore: asyncio.Semaphore,
) -> SweepResult:
    """
    Primero verifica si el host responde (ping TCP).
    Si responde, hace el scan completo. Si no, lo marca unreachable sin esperar.
    """
    async with semaphore:
        alive = await _tcp_ping(ip, asyncio.Semaphore(1))
        if not alive:
            return SweepResult(ip=ip, open_ports=[], reachable=False)
        try:
            results   = await scan(ip, ports=ports)
            open_ports = [r for r in results if r.state == "open"]
            log.debug(f"[green]{ip}[/] — {len(open_ports)} puertos abiertos")
            return SweepResult(ip=ip, open_ports=open_ports, reachable=True)
        except Exception as exc:
            log.debug(f"Error escaneando {ip}: {exc}")
            return SweepResult(ip=ip, reachable=False)


# ── Función pública principal ─────────────────────────────────────────────────
async def sweep(
    cidr:      str,
    ports:     list[int] | None = None,
    max_hosts: int = 30,
) -> list[SweepResult]:
    """
    Barre todas las IPs de un rango CIDR en busca de puertos abiertos.

    Args:
        cidr:      Rango en notación CIDR, ej. '192.168.1.0/24'.
        ports:     Puertos a escanear por host activo. None = COMMON_PORTS.
        max_hosts: Hosts escaneados en paralelo (default 30).

    Returns:
        Lista de SweepResult para todos los hosts, activos e inactivos.
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    ips = expand_cidr(cidr)
    if not ips:
        log.warning(f"CIDR inválido o vacío: {cidr}")
        return []

    if len(ips) > MAX_CIDR_HOSTS:
        log.error(
            f"Rango demasiado grande: {len(ips)} hosts en [cyan]{cidr}[/]. "
            f"Límite: {MAX_CIDR_HOSTS}. Usa un rango /24 o menor."
        )
        return []

    log.info(
        f"CIDR sweep → [cyan]{cidr}[/] "
        f"({len(ips)} hosts × {len(ports)} puertos)"
    )

    semaphore = asyncio.Semaphore(max_hosts)
    tasks     = [_sweep_host(ip, ports, semaphore) for ip in ips]
    results: list[SweepResult] = await asyncio.gather(*tasks)

    active = [r for r in results if r.reachable and r.open_ports]
    log.info(
        f"Sweep completado — "
        f"[green]{len(active)} hosts activos[/] de {len(ips)} escaneados"
    )

    return results