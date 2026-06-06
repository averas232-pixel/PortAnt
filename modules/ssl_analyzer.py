"""
modules/ssl_analyzer.py — Análisis de certificados SSL/TLS.
Usa únicamente la stdlib de Python, sin dependencias externas.
"""

import asyncio
import ssl
import socket
import datetime
from dataclasses import dataclass, field

from config import (
    TIMEOUT_SSL,
    INSECURE_PROTOCOLS,
    CERT_EXPIRY_WARN_DAYS,
    CERT_EXPIRY_CRIT_DAYS,
)
from utils.logger import get_logger

log = get_logger(__name__)

SEV_INFO = "info"
SEV_WARN = "warn"
SEV_CRIT = "critical"


# ── Dataclass de resultado ────────────────────────────────────────────────────
@dataclass
class SSLResult:
    host:            str
    port:            int
    valid:           bool
    subject:         str
    issuer:          str
    expires_on:      str
    expires_in_days: int
    protocols:       list[str]             = field(default_factory=list)
    findings:        list[tuple[str, str]] = field(default_factory=list)

    def __str__(self) -> str:
        lines = [
            f"  host:      {self.host}:{self.port}",
            f"  subject:   {self.subject}",
            f"  issuer:    {self.issuer}",
            f"  vence:     {self.expires_on} ({self.expires_in_days}d)",
            f"  protocolos: {', '.join(self.protocols) if self.protocols else 'n/a'}",
            f"  hallazgos ({len(self.findings)}):",
        ]
        for sev, msg in self.findings:
            tag = {"info": "[*]", "warn": "[!]", "critical": "[!!]"}.get(sev, "[?]")
            lines.append(f"    {tag} {msg}")
        return "\n".join(lines)


# ── Helpers de fecha ──────────────────────────────────────────────────────────
def _parse_cert_date(date_str: str) -> datetime.datetime:
    """Convierte la fecha del certificado a datetime."""
    return datetime.datetime.strptime(date_str, "%b %d %H:%M:%S %Y %Z")


# ── Obtener certificado CON verificación (modo normal) ────────────────────────
def _get_cert_info(host: str, port: int) -> dict:
    """
    Conexión TLS con verificación completa.
    Lanza SSLCertVerificationError si el certificado es inválido o vencido.
    """
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=TIMEOUT_SSL) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return {
                "cert":     ssock.getpeercert(),
                "protocol": ssock.version(),
                "cipher":   ssock.cipher(),
            }


# ── Parser de certificado DER binario ────────────────────────────────────────
def _parse_der_cert(raw: bytes) -> dict:
    """
    Convierte un certificado DER binario al formato dict que usa ssl.getpeercert().
    Usa la librería 'cryptography' si está instalada (recomendado).
    Si no está, convierte DER→PEM y vuelve a parsear con ssl — esto funciona
    porque ssl puede leer su propio formato PEM y extraer los campos.
    Retorna dict vacío si ningún método funciona.
    """
    if not raw:
        return {}

    # ── Intento 1: cryptography (más completo, extrae todos los campos) ───────
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend

        cert_obj  = x509.load_der_x509_certificate(raw, default_backend())
        not_after = cert_obj.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT")

        # Construir subject/issuer en el formato que espera el resto del código
        def _rdn(name) -> tuple:
            mapping = {
                "COMMON_NAME":        "commonName",
                "ORGANIZATION_NAME":  "organizationName",
                "COUNTRY_NAME":       "countryName",
            }
            return tuple(
                ((mapping.get(attr.oid._name.upper(), attr.oid._name), attr.value),)
                for attr in name
            )

        san_list: list[tuple[str, str]] = []
        try:
            san_ext = cert_obj.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            san_list = [("DNS", name) for name in san_ext.value.get_values_for_type(x509.DNSName)]
        except Exception:
            pass

        return {
            "subject":          _rdn(cert_obj.subject),
            "issuer":           _rdn(cert_obj.issuer),
            "notAfter":         not_after,
            "subjectAltName":   san_list,
            "signatureAlgorithm": str(cert_obj.signature_hash_algorithm.name) if cert_obj.signature_hash_algorithm else "",
        }

    except ImportError:
        pass  # cryptography no instalada — usar método alternativo
    except Exception as exc:
        log.debug(f"cryptography parse falló: {exc}")

    # ── Intento 2: DER → PEM → ssl.PEM_cert_to_DER_cert (solo stdlib) ────────
    try:
        import base64
        pem = (
            "-----BEGIN CERTIFICATE-----\n"
            + base64.b64encode(raw).decode()
            + "\n-----END CERTIFICATE-----\n"
        )
        # ssl puede leer PEM y devolver el dict completo
        parsed = ssl._ssl._test_decode_cert(pem)  # type: ignore[attr-defined]
        if parsed:
            log.debug("Certificado DER parseado via ssl interno")
            return parsed
    except Exception as exc:
        log.debug(f"ssl interno parse falló: {exc}")

    log.debug(f"Certificado binario no parseable — {len(raw)} bytes")
    return {}


# ── Obtener certificado SIN verificación (certificados vencidos / autofirmados) ─
def _get_cert_info_unsafe(host: str, port: int) -> dict:
    """
    Conexión TLS sin verificar validez del certificado.
    Usado cuando el certificado está vencido, autofirmado o tiene errores de CA.
    Retorna el certificado tal cual para analizarlo.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=TIMEOUT_SSL) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert     = ssock.getpeercert()
            protocol = ssock.version()
            cipher   = ssock.cipher()

            # Con CERT_NONE el dict viene vacío — parsear desde forma binaria
            if not cert:
                cert = _parse_der_cert(ssock.getpeercert(binary_form=True))

            return {
                "cert":     cert,
                "protocol": protocol,
                "cipher":   cipher,
                "unsafe":   True,
            }


# ── Detección de protocolos activos ──────────────────────────────────────────
def _check_protocol_support(host: str, port: int) -> list[str]:
    """
    Prueba TLS 1.0, 1.1, 1.2 y 1.3 individualmente.
    Retorna los protocolos que el servidor acepta.
    """
    protocol_map: dict[str, ssl.TLSVersion] = {
        "TLSv1.3": ssl.TLSVersion.TLSv1_3,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    }

    # TLS 1.0 y 1.1 dependen de la versión de OpenSSL compilada
    for name, attr in [("TLSv1.1", "TLSv1_1"), ("TLSv1", "TLSv1")]:
        try:
            protocol_map[name] = getattr(ssl.TLSVersion, attr)
        except AttributeError:
            log.debug(f"{name} no disponible en esta versión de OpenSSL")

    supported: list[str] = []

    for name, version in protocol_map.items():
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname  = False
            ctx.verify_mode     = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version

            with socket.create_connection((host, port), timeout=TIMEOUT_SSL) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    supported.append(name)
                    log.debug(f"Protocolo activo: [yellow]{name}[/]")

        except (ssl.SSLError, OSError, ConnectionResetError):
            pass  # protocolo rechazado por el servidor — comportamiento esperado

    return supported


# ── Construcción de hallazgos de seguridad ───────────────────────────────────
def _build_findings(
    cert:            dict,
    protocols:       list[str],
    expires_in_days: int,
    unsafe:          bool = False,
) -> list[tuple[str, str]]:
    """
    Analiza el certificado y los protocolos activos.
    Retorna lista de (severidad, mensaje) ordenada por criticidad.
    """
    findings: list[tuple[str, str]] = []

    # ── Advertencia de modo sin verificación ──────────────────────────────────
    if unsafe:
        findings.append((SEV_WARN, "Certificado analizado sin verificación de CA"))

    # ── Vigencia del certificado ──────────────────────────────────────────────
    if expires_in_days < 0:
        findings.append((SEV_CRIT,
            f"Certificado VENCIDO hace {abs(expires_in_days)} dias"))
    elif expires_in_days <= CERT_EXPIRY_CRIT_DAYS:
        findings.append((SEV_CRIT,
            f"Certificado vence en {expires_in_days} dias — CRITICO"))
    elif expires_in_days <= CERT_EXPIRY_WARN_DAYS:
        findings.append((SEV_WARN,
            f"Certificado vence en {expires_in_days} dias — renovar pronto"))
    else:
        findings.append((SEV_INFO,
            f"Certificado valido por {expires_in_days} dias"))

    # ── Protocolos inseguros ──────────────────────────────────────────────────
    for proto in protocols:
        if proto in INSECURE_PROTOCOLS:
            findings.append((SEV_CRIT,
                f"{proto} activo — vulnerable (RFC 8996)"))
        else:
            findings.append((SEV_INFO,
                f"{proto} soportado"))

    # ── Firma SHA-1 ───────────────────────────────────────────────────────────
    sig_alg = cert.get("signatureAlgorithm", "")
    if sig_alg and "sha1" in sig_alg.lower():
        findings.append((SEV_WARN, f"Firma SHA-1 detectada: {sig_alg}"))

    # ── Subject Alternative Names ─────────────────────────────────────────────
    san = cert.get("subjectAltName", [])
    if not san:
        findings.append((SEV_WARN, "Sin Subject Alternative Names (SAN)"))
    else:
        findings.append((SEV_INFO, f"{len(san)} SANs en el certificado"))

    # ── Cert vacío (CERT_NONE sin datos) ─────────────────────────────────────
    if not cert:
        findings.append((SEV_WARN,
            "No se pudo obtener detalle del certificado — servidor puede usar pinning"))

    return findings


# ── Función pública principal ─────────────────────────────────────────────────
async def analyze(host: str, port: int = 443) -> SSLResult | None:
    """
    Analiza el certificado SSL/TLS de host:port.
    Intenta primero con verificación completa; si falla por cert inválido,
    reintenta sin verificación para poder analizar el certificado igual.

    Args:
        host: dominio o IP del objetivo.
        port: puerto HTTPS (default 443).

    Returns:
        SSLResult con todos los hallazgos, o None si no hay SSL en ese puerto.
    """
    log.info(f"Análisis SSL/TLS → [cyan]{host}:{port}[/]")
    loop   = asyncio.get_event_loop()
    unsafe = False

    # ── Intento 1: verificación estricta ─────────────────────────────────────
    try:
        info = await loop.run_in_executor(None, _get_cert_info, host, port)

    except ssl.SSLCertVerificationError as exc:
        log.warning(f"Cert inválido o vencido en {host} — reintentando sin verificación")
        unsafe = True
        try:
            info = await loop.run_in_executor(None, _get_cert_info_unsafe, host, port)
        except Exception as exc2:
            log.warning(f"No se pudo obtener certificado de {host}:{port} — {exc2}")
            return None

    except ConnectionRefusedError:
        log.warning(f"Puerto {port} cerrado en {host} — sin SSL")
        return None

    except OSError as exc:
        log.warning(f"Error de red conectando a {host}:{port} — {exc}")
        return None

    except ssl.SSLError as exc:
        log.warning(f"Error SSL en {host}:{port} — {exc}")
        return None

    # ── Extraer datos del certificado ─────────────────────────────────────────
    cert      = info.get("cert", {})
    is_unsafe = info.get("unsafe", False) or unsafe

    subject   = dict(x[0] for x in cert.get("subject", []))
    issuer    = dict(x[0] for x in cert.get("issuer",  []))
    cn        = subject.get("commonName",      "desconocido")
    issuer_cn = issuer.get("organizationName",
                issuer.get("commonName",       "desconocido"))

    # ── Fechas de vigencia ────────────────────────────────────────────────────
    not_after_str = cert.get("notAfter", "")
    if not_after_str:
        not_after       = _parse_cert_date(not_after_str)
        now_utc         = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        expires_in_days = (not_after - now_utc).days
        expires_on      = not_after.strftime("%Y-%m-%d")
    else:
        # Sin fecha — certificado no parseado correctamente
        expires_in_days = -9999
        expires_on      = "desconocida"

    # ── Protocolos activos ────────────────────────────────────────────────────
    protocols = await loop.run_in_executor(
        None, _check_protocol_support, host, port
    )

    # ── Hallazgos ─────────────────────────────────────────────────────────────
    findings = _build_findings(cert, protocols, expires_in_days, unsafe=is_unsafe)

    result = SSLResult(
        host=host,
        port=port,
        valid=expires_in_days > 0,
        subject=cn,
        issuer=issuer_cn,
        expires_on=expires_on,
        expires_in_days=expires_in_days,
        protocols=protocols,
        findings=findings,
    )

    crit_count = sum(1 for sev, _ in findings if sev == SEV_CRIT)
    warn_count = sum(1 for sev, _ in findings if sev == SEV_WARN)
    log.info(
        f"SSL analizado — "
        f"[red]{crit_count} criticos[/] / [yellow]{warn_count} alertas[/]"
    )

    return result