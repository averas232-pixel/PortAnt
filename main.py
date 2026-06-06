"""
main.py — Punto de entrada de PortAnt.
Modo CLI: python main.py --target ejemplo.com --out markdown
Modo TUI: python main.py  (sin argumentos)
"""

import argparse
import asyncio
import sys

from config import APP_NAME, APP_VERSION
from utils.logger import get_logger, console
from utils.network import classify_target, normalize_target, TargetType
from modules.port_scanner import scan
from modules.subdomain_enum import enumerate as enum_subdomains
from modules.ssl_analyzer import analyze as analyze_ssl
from modules.cidr_sweep import sweep
from modules.report_generator import ReconReport, generate

log = get_logger(__name__)


# ── Banner de inicio ──────────────────────────────────────────────────────────
def print_banner() -> None:
    console.print(f"""[bold cyan]
  ██████╗  ██████╗ ██████╗ ████████╗ █████╗ ███╗   ██╗████████╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔══██╗████╗  ██║╚══██╔══╝
  ██████╔╝██║   ██║██████╔╝   ██║   ███████║██╔██╗ ██║   ██║
  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ██╔══██║██║╚████║   ██║
  ██║     ╚██████╔╝██║  ██║   ██║   ██║  ██║██║ ╚███║   ██║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚══╝   ╚═╝
[/bold cyan]  [dim]v{APP_VERSION} — domains · IPs · CIDR ranges — authorized audits only[/dim]
""")


# ── Pipeline principal ────────────────────────────────────────────────────────
async def run_recon(
    target:  str,
    modules: list[str],
    fmt:     str,
) -> None:
    """
    Ejecuta los módulos seleccionados sobre el target y genera el reporte.
    """
    target   = normalize_target(target)
    ttype    = classify_target(target)

    if ttype == TargetType.INVALID:
        log.error(f"Target inválido: [bold]{target}[/]")
        sys.exit(1)

    console.rule(f"[cyan]Target: {target}[/]  [dim]({ttype.name})[/]")

    report = ReconReport(target=target)

    # ── CIDR sweep ────────────────────────────────────────────────────────────
    if ttype == TargetType.CIDR or "cidr" in modules:
        if ttype != TargetType.CIDR:
            log.warning("--modules cidr requiere un target CIDR (ej. 192.168.1.0/24)")
        else:
            report.sweep = await sweep(target)
            # También extraemos todos los puertos abiertos del sweep para el reporte
            for host_result in report.sweep:
                report.ports.extend(host_result.open_ports)

    # ── Módulos estándar (IP o dominio) ───────────────────────────────────────
    else:
        run_all   = "all"   in modules
        run_ports = "ports" in modules or run_all
        run_sub   = "sub"   in modules or run_all
        run_ssl   = "ssl"   in modules or run_all

        tasks = {}

        if run_ports:
            tasks["ports"] = scan(target)
        if run_sub and ttype == TargetType.DOMAIN:
            # Subdominios solo tiene sentido en dominios, no en IPs
            tasks["sub"] = enum_subdomains(target)
        if run_ssl and ttype in (TargetType.DOMAIN, TargetType.IP):
            # SSL corre en dominios e IPs — routers, servidores internos, etc.
            tasks["ssl"] = analyze_ssl(target)

        if not tasks:
            log.warning("Ningún módulo aplicable para este target/modo.")
            return

        # Ejecutar en paralelo con return_exceptions para que un fallo
        # no cancele los demás módulos
        keys    = list(tasks.keys())
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)

        for key, result in zip(keys, results):
            if isinstance(result, Exception):
                log.error(f"Módulo '{key}' falló: {result}")
                continue
            if key == "ports":
                report.ports = result
            elif key == "sub":
                report.subdomains = result
            elif key == "ssl":
                report.ssl = result

    # ── Resumen en consola ────────────────────────────────────────────────────
    console.rule("[cyan]Resultados[/]")

    open_ports = [r for r in report.ports if r.state == "open"]
    console.print(f"  [green]Puertos abiertos:[/]  {len(open_ports)}")
    for r in open_ports:
        console.print(f"    [cyan]{r.port:>5}/tcp[/]  {r.service}")

    if report.subdomains:
        live = [s for s in report.subdomains if s.ip]
        console.print(f"\n  [green]Subdominios:[/]  {len(report.subdomains)} encontrados, {len(live)} resueltos")
        for s in report.subdomains[:10]:
            ip_str = s.ip or "nxdomain"
            console.print(f"    [cyan]{s.hostname:<40}[/]  {ip_str}")
        if len(report.subdomains) > 10:
            console.print(f"    [dim]... y {len(report.subdomains) - 10} más en el reporte[/]")

    if report.ssl:
        crit = sum(1 for sev, _ in report.ssl.findings if sev == "critical")
        warn = sum(1 for sev, _ in report.ssl.findings if sev == "warn")
        console.print(f"\n  [green]SSL:[/]  {report.ssl.subject}  |  vence {report.ssl.expires_on}")
        console.print(f"         [red]{crit} críticos[/]  [yellow]{warn} warnings[/]")

    # ── Generar reporte ───────────────────────────────────────────────────────
    console.rule("[cyan]Reporte[/]")
    output = generate(report, fmt=fmt)
    console.print(f"  [green]Guardado en:[/] {output}\n")


# ── CLI ───────────────────────────────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_NAME.lower(),
        description=f"{APP_NAME} v{APP_VERSION} — Automated recon tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
ejemplos:
  python main.py --target ejemplo.com
  python main.py --target ejemplo.com --modules ports ssl
  python main.py --target 192.168.1.0/24 --modules cidr
  python main.py --target ejemplo.com --out pdf
        """,
    )
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Dominio, IP o rango CIDR a analizar",
    )
    parser.add_argument(
        "--modules", "-m",
        nargs="+",
        default=["all"],
        choices=["all", "ports", "sub", "ssl", "cidr"],
        help="Módulos a ejecutar (default: all)",
    )
    parser.add_argument(
        "--out", "-o",
        default="both",
        choices=["markdown", "pdf", "both"],
        help="Formato del reporte (default: markdown)",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"{APP_NAME} {APP_VERSION}",
    )
    return parser

# ── Entry point ───────────────────────────────────────────────────────────────
def main() -> None:
    parser = build_parser()

    # Sin argumentos → lanzar TUI
    if len(sys.argv) == 1:
        from ui.app import PortAntApp
        PortAntApp().run()
        return

    args = parser.parse_args()
    print_banner()
    asyncio.run(run_recon(
        target=args.target,
        modules=args.modules,
        fmt=args.out,
    ))


if __name__ == "__main__":
    main()