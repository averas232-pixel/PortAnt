"""
config.py — Constantes globales de PortAnt.
Todos los módulos importan desde aquí. Nunca hardcodear valores directamente.
"""

from pathlib import Path

# ── Rutas del proyecto ────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).parent
WORDLISTS  = BASE_DIR / "wordlists"
REPORTS    = BASE_DIR / "reports"

SUBDOMAINS_WORDLIST = WORDLISTS / "subdomains-top1024.txt"

# ── Timeouts (segundos) ───────────────────────────────────────────────────────
TIMEOUT_PORT    = 1.5   # tiempo máximo por intento de conexión TCP
TIMEOUT_HTTP    = 8.0   # requests a crt.sh y otras APIs
TIMEOUT_SSL     = 5.0   # handshake TLS

# ── Concurrencia ──────────────────────────────────────────────────────────────
MAX_PORT_CONCURRENCY      = 512   # semáforo asyncio para port scanner
MAX_SUBDOMAIN_CONCURRENCY = 100   # semáforo asyncio para brute-force DNS
MAX_CIDR_HOSTS            = 254   # hard limit: bloquea rangos mayores a /24

# ── Puertos TCP comunes (los más relevantes para auditoría) ───────────────────
COMMON_PORTS: dict[int, str] = {
    21:    "ftp",
    22:    "ssh",
    23:    "telnet",
    25:    "smtp",
    53:    "dns",
    80:    "http",
    110:   "pop3",
    111:   "rpcbind",
    135:   "msrpc",
    139:   "netbios-ssn",
    143:   "imap",
    443:   "https",
    445:   "microsoft-ds",
    993:   "imaps",
    995:   "pop3s",
    1433:  "mssql",
    1521:  "oracle",
    2049:  "nfs",
    3306:  "mysql",
    3389:  "rdp",
    5432:  "postgresql",
    5900:  "vnc",
    6379:  "redis",
    8080:  "http-alt",
    8443:  "https-alt",
    8888:  "http-alt-2",
    9200:  "elasticsearch",
    27017: "mongodb",
}

# ── Protocolos SSL/TLS considerados inseguros ─────────────────────────────────
INSECURE_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}

# ── Días de anticipación para alertar sobre vencimiento de certificado ────────
CERT_EXPIRY_WARN_DAYS  = 30
CERT_EXPIRY_CRIT_DAYS  = 7

# ── Versión y metadata ────────────────────────────────────────────────────────
APP_NAME    = "PortAnt"
APP_VERSION = "0.1.0"
APP_AUTHOR  = "antony"