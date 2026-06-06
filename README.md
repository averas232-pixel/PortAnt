```
  ██████╗  ██████╗ ██████╗ ████████╗ █████╗ ███╗   ██╗████████╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔══██╗████╗  ██║╚══██╔══╝
  ██████╔╝██║   ██║██████╔╝   ██║   ███████║██╔██╗ ██║   ██║
  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ██╔══██║██║╚████║   ██║
  ██║     ╚██████╔╝██║  ██║   ██║   ██║  ██║██║ ╚███║   ██║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚══╝   ╚═╝
```

# PortAnt v0.1.0

Herramienta de reconocimiento automatizado para **auditorías autorizadas** y aprendizaje en ciberseguridad.  
Construida en Python 3.11 con `asyncio`, interfaz TUI interactiva via `Textual`.

> ⚠️ **Uso exclusivo en sistemas propios o con autorización explícita del propietario.**  
> El autor no se responsabiliza por el uso indebido de esta herramienta.

---

## Características

| Módulo | Descripción |
|---|---|
| `port_scanner` | Escaneo TCP asíncrono con detección de banners |
| `subdomain_enum` | Enumeración via crt.sh + fuerza bruta (wordlist incluida) |
| `ssl_analyzer` | Análisis de certificados y detección de protocolos inseguros |
| `cidr_sweep` | Barrido de rangos completos con ping TCP previo |
| `report_generator` | Exporta resultados a Markdown o PDF |

---

## Requisitos

- Python 3.10+
- pip

---

## Instalación

```bash
# 1. Clonar el repositorio
git clone https://github.com/averas232-pixel/PortAnt.git
cd PortAnt

# 2. Crear entorno virtual
python -m venv .venv

# 3. Activar entorno virtual
# Windows:
.venv\Scripts\Activate.ps1
# Linux/Mac:
source .venv/bin/activate

# 4. Instalar dependencias
pip install -r requirements.txt
```

---

## Uso

### Interfaz TUI interactiva
```bash
python main.py
```

### Línea de comandos

```bash
# Escaneo de puertos
python main.py --target ejemplo.com --modules ports

# Enumeración de subdominios
python main.py --target ejemplo.com --modules sub

# Análisis SSL/TLS
python main.py --target ejemplo.com --modules ssl

# Todo en uno
python main.py --target ejemplo.com --modules all

# IP privada
python main.py --target 192.168.0.1 --modules ports ssl

# Rango CIDR
python main.py --target 192.168.0.0/24 --modules cidr

# Exportar a PDF
python main.py --target ejemplo.com --modules all --out pdf
```

### Atajos de teclado en la TUI

| Tecla | Acción |
|---|---|
| `r` | Iniciar escaneo |
| `q` | Detener / salir |
| `Tab` | Cambiar de pestaña |
| `1-5` | Saltar a pestaña directa |
| `j / k` | Scroll en el log |
| `G` | Ir al final del log |

---

## Estructura del proyecto

```
PortAnt/
├── main.py                  # Entrypoint CLI
├── config.py                # Configuración global
├── requirements.txt
├── modules/
│   ├── port_scanner.py      # Escaneo TCP asyncio
│   ├── subdomain_enum.py    # crt.sh + brute-force
│   ├── ssl_analyzer.py      # Análisis SSL/TLS
│   ├── cidr_sweep.py        # Barrido de rangos CIDR
│   └── report_generator.py  # Markdown / PDF
├── ui/
│   ├── app.py               # Aplicación Textual principal
│   ├── screens/
│   └── widgets/
├── utils/
│   ├── logger.py
│   └── network.py
└── wordlists/
    └── subdomains-top1024.txt
```

---

## Targets para pruebas autorizadas

| Target | Propósito |
|---|---|
| `scanme.nmap.org` | Host oficial de Nmap para pruebas |
| `expired.badssl.com` | Certificado SSL vencido |
| `self-signed.badssl.com` | Certificado autofirmado |
| `tls-v1-0.badssl.com` | TLS 1.0 habilitado |
| `192.168.0.1` | Tu router local |

---

## Stack técnico

- **Python 3.11** — lenguaje principal
- **asyncio** — concurrencia I/O para escaneo masivo
- **Textual** — interfaz TUI interactiva
- **Rich** — logging con colores y severidad
- **requests** — consultas a crt.sh
- **cryptography** — parsing de certificados X.509
- **fpdf2** — generación de reportes PDF

---

## Autor

**Antony Vera** — [@averas232-pixel](https://github.com/averas232-pixel)  
Proyecto educativo — portafolio de ciberseguridad

