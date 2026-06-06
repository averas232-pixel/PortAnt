"""
modules/subdomain_enum.py — Enumeración de subdominios.
Dos fuentes: API pública crt.sh (pasiva) + fuerza bruta DNS (activa).
"""

import asyncio
import json
import socket
from dataclasses import dataclass, field

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import (
    MAX_SUBDOMAIN_CONCURRENCY,
    SUBDOMAINS_WORDLIST,
    TIMEOUT_HTTP,
)
from utils.logger import get_logger

log = get_logger(__name__)


# ── Dataclass de resultado ────────────────────────────────────────────────────
@dataclass
class SubdomainResult:
    hostname: str
    ip:       str | None
    source:   str          # "crt.sh" | "bruteforce"

    def __str__(self) -> str:
        ip_str = self.ip if self.ip else "nxdomain"
        return f"{self.hostname:<45}  {ip_str:<18}  [{self.source}]"


# ── Sesión HTTP con retry automático ─────────────────────────────────────────
def _build_session() -> requests.Session:
    """
    Crea una sesión requests con reintentos automáticos ante fallos de red.
    Reintenta hasta 3 veces con backoff exponencial en errores 5xx y
    problemas de conexión. Evita que un timeout puntual de crt.sh
    cancele toda la enumeración.
    """
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=1.0,          # espera 1s, 2s, 4s entre reintentos
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://",  adapter)
    return session


# ── Fuente 1: crt.sh (Certificate Transparency logs) ─────────────────────────
def _fetch_crtsh(domain: str) -> list[str]:
    """
    Consulta crt.sh para obtener subdominios registrados en
    logs de Certificate Transparency. No requiere API key.
    Retorna lista de hostnames únicos.

    Usa timeout separado para connect (5s) y read (TIMEOUT_HTTP).
    Si crt.sh no responde, retorna lista vacía sin bloquear el pipeline.
    """
    url     = f"https://crt.sh/?q=%.{domain}&output=json"
    session = _build_session()
    try:
        # Timeout como tupla: (connect_timeout, read_timeout)
        resp = session.get(url, timeout=(5.0, TIMEOUT_HTTP))
        resp.raise_for_status()
        entries = json.loads(resp.text)

        hostnames: set[str] = set()
        for entry in entries:
            name = entry.get("name_value", "")
            for line in name.splitlines():
                line = line.strip().lstrip("*.")
                if line.endswith(domain) and line != domain:
                    hostnames.add(line.lower())

        log.info(f"crt.sh → [cyan]{len(hostnames)}[/] entradas para {domain}")
        return sorted(hostnames)

    except requests.RequestException as exc:
        log.warning(f"crt.sh no disponible: {exc}")
        return []
    except (json.JSONDecodeError, KeyError) as exc:
        log.warning(f"crt.sh respuesta malformada: {exc}")
        return []


# ── Fuente 2: fuerza bruta DNS ────────────────────────────────────────────────
def _load_wordlist() -> list[str]:
    """Carga la wordlist de subdominios desde disco."""
    if not SUBDOMAINS_WORDLIST.exists():
        log.warning(f"Wordlist no encontrada: {SUBDOMAINS_WORDLIST}")
        return []
    words = SUBDOMAINS_WORDLIST.read_text(encoding="utf-8").splitlines()
    words = [w.strip() for w in words if w.strip() and not w.startswith("#")]
    log.info(f"Wordlist cargada: [cyan]{len(words)}[/] palabras")
    return words


async def _resolve_subdomain(
    hostname:  str,
    semaphore: asyncio.Semaphore,
) -> SubdomainResult | None:
    """
    Resuelve un hostname en un hilo separado (socket es bloqueante).
    Retorna None si no resuelve (NXDOMAIN).
    """
    async with semaphore:
        try:
            loop = asyncio.get_event_loop()
            ip = await loop.run_in_executor(
                None,
                socket.gethostbyname,
                hostname,
            )
            log.debug(f"[green]+[/] {hostname} → {ip}")
            return SubdomainResult(hostname=hostname, ip=ip, source="bruteforce")
        except socket.gaierror:
            return None


async def _bruteforce(domain: str) -> list[SubdomainResult]:
    """
    Prueba cada palabra de la wordlist como subdominio del dominio objetivo.
    """
    words = _load_wordlist()
    if not words:
        return []

    log.info(f"Brute-force DNS iniciado → [cyan]{domain}[/]")
    semaphore = asyncio.Semaphore(MAX_SUBDOMAIN_CONCURRENCY)

    tasks = [
        _resolve_subdomain(f"{word}.{domain}", semaphore)
        for word in words
    ]

    raw: list[SubdomainResult | None] = await asyncio.gather(*tasks)
    found = [r for r in raw if r is not None]

    log.info(f"Brute-force completado → [green]{len(found)} subdominios[/] resueltos")
    return found


# ── Función pública principal ─────────────────────────────────────────────────
async def enumerate(domain: str) -> list[SubdomainResult]:
    """
    Combina crt.sh + fuerza bruta y deduplica por hostname.

    Args:
        domain: dominio base, ej. 'ejemplo.com'

    Returns:
        Lista de SubdomainResult únicos, ordenados alfabéticamente.
    """
    log.info(f"Enumeración de subdominios → [cyan]{domain}[/]")

    # crt.sh corre en hilo (requests es síncrono)
    loop = asyncio.get_event_loop()
    crtsh_hostnames = await loop.run_in_executor(None, _fetch_crtsh, domain)

    # Resolver IPs de los subdominios encontrados en crt.sh
    semaphore = asyncio.Semaphore(MAX_SUBDOMAIN_CONCURRENCY)
    crtsh_tasks = [
        _resolve_subdomain(h, semaphore) for h in crtsh_hostnames
    ]
    crtsh_raw = await asyncio.gather(*crtsh_tasks)

    crtsh_results = [
        SubdomainResult(
            hostname=h,
            ip=r.ip if r else None,
            source="crt.sh",
        )
        for h, r in zip(crtsh_hostnames, crtsh_raw)
    ]

    # Fuerza bruta
    brute_results = await _bruteforce(domain)

    # Deduplicar: crt.sh tiene prioridad sobre bruteforce
    seen: set[str] = set()
    combined: list[SubdomainResult] = []

    for result in crtsh_results + brute_results:
        if result.hostname not in seen:
            seen.add(result.hostname)
            combined.append(result)

    combined.sort(key=lambda r: r.hostname)

    log.info(
        f"Total subdominios únicos: [green]{len(combined)}[/] "
        f"(crt.sh: {len(crtsh_results)} | bruteforce: {len(brute_results)})"
    )
    return combined