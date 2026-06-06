"""
utils/network.py — Validación y clasificación de targets.
Detecta si el input es una IP, dominio o rango CIDR, y resuelve DNS.
"""

import ipaddress
import re
import socket
from enum import Enum, auto


class TargetType(Enum):
    IP     = auto()
    DOMAIN = auto()
    CIDR   = auto()
    INVALID = auto()


def classify_target(target: str) -> TargetType:
    """
    Clasifica el string ingresado por el usuario.

    Ejemplos:
        '192.168.1.1'       → TargetType.IP
        '192.168.1.0/24'    → TargetType.CIDR
        'ejemplo.com'       → TargetType.DOMAIN
        'basura$$'          → TargetType.INVALID
    """
    target = target.strip()

    # Intentar CIDR primero (antes que IP, porque /24 también es IP válida sin máscara)
    try:
        ipaddress.ip_network(target, strict=False)
        if "/" in target:
            return TargetType.CIDR
        return TargetType.IP
    except ValueError:
        pass

    # Validar dominio con regex simple pero suficiente
    domain_pattern = re.compile(
        r"^(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,}$"
    )
    if domain_pattern.match(target):
        return TargetType.DOMAIN

    return TargetType.INVALID


def resolve_domain(domain: str) -> str | None:
    """
    Resuelve un dominio a su IP (registro A).
    Retorna None si la resolución falla.

    Ejemplo:
        resolve_domain('ejemplo.com') → '93.184.216.34'
    """
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def expand_cidr(cidr: str) -> list[str]:
    """
    Expande un rango CIDR a lista de IPs como strings.
    Excluye la dirección de red y broadcast.

    Ejemplo:
        expand_cidr('192.168.1.0/30') → ['192.168.1.1', '192.168.1.2']
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        # hosts() excluye red y broadcast automáticamente
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        return []


def normalize_target(target: str) -> str:
    """
    Limpia el input del usuario: quita espacios, http://, https://, trailing slashes.

    Ejemplo:
        normalize_target('  https://ejemplo.com/  ') → 'ejemplo.com'
    """
    target = target.strip()
    target = re.sub(r"^https?://", "", target)
    target = target.rstrip("/")
    return target