"""
modules/report_generator.py — Generador de reportes profesionales en PDF y Markdown v0.2
Mejoras: Alcance, interpretación automática, colores visuales, pie corporativo
"""

import datetime
from dataclasses import dataclass, field
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, KeepTogether
)
from reportlab.pdfgen import canvas

from config import APP_NAME, APP_VERSION, REPORTS
from modules.port_scanner import PortResult
from modules.subdomain_enum import SubdomainResult
from modules.ssl_analyzer import SSLResult, SEV_CRIT, SEV_WARN
from modules.cidr_sweep import SweepResult
from utils.logger import get_logger

log = get_logger(__name__)


@dataclass
class ReconReport:
    target: str
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    ports: list[PortResult] = field(default_factory=list)
    subdomains: list[SubdomainResult] = field(default_factory=list)
    ssl: SSLResult | None = None
    sweep: list[SweepResult] = field(default_factory=list)


def _build_markdown(report: ReconReport) -> str:
    """Construye el contenido Markdown del reporte."""
    lines = [f"# {APP_NAME} v{APP_VERSION} — Reporte de Auditoría", ""]
    
    open_ports = [r for r in report.ports if r.state == "open"]
    crit_count = sum(1 for sev, _ in report.ssl.findings if sev == SEV_CRIT) if report.ssl else 0
    
    lines += [
        "## Resumen Ejecutivo",
        "",
        f"| Métrica | Valor |",
        f"|---------|-------|",
        f"| Target | {report.target} |",
        f"| Puertos abiertos | {len(open_ports)} |",
        f"| Subdominios | {len(report.subdomains)} |",
        f"| Hallazgos críticos SSL | {crit_count} |",
        "",
        "## Puertos Abiertos",
        "",
    ]
    
    if open_ports:
        lines += ["| Puerto | Servicio | Banner |", "|--------|----------|--------|"]
        for p in open_ports:
            banner = (p.banner or "-")[:50]
            lines.append(f"| {p.port} | {p.service} | {banner} |")
    else:
        lines.append("_No se encontraron puertos abiertos._")
    
    return "\n".join(lines)


def _generate_interpretation(report: ReconReport) -> str:
    """Genera interpretación automática de los resultados."""
    open_ports = [r for r in report.ports if r.state == "open"]
    services = [p.service.lower() for p in open_ports]
    
    interpretation = []
    
    # Análisis de servicios expuestos
    if not open_ports:
        interpretation.append("• No se detectaron servicios expuestos en los puertos analizados.")
    else:
        interpretation.append(f"• Se identificaron {len(open_ports)} servicios activos en el objetivo.")
        
        # Servicios web
        web_services = [s for s in services if s in ['http', 'https', 'nginx', 'apache', 'iis']]
        if web_services:
            interpretation.append(f"• Servicios web detectados ({', '.join(set(web_services))}) — exposición de interfaz pública.")
        
        # Servicios administrativos
        admin_services = [s for s in services if s in ['ssh', 'telnet', 'ftp', 'rdp', 'vnc']]
        if admin_services:
            interpretation.append(f"⚠️ Servicios administrativos expuestos ({', '.join(set(admin_services))}) — riesgo de acceso no autorizado.")
        else:
            interpretation.append("✅ No se detectaron servicios administrativos expuestos (SSH, Telnet, FTP, RDP).")
        
        # Servicios de base de datos
        db_services = [s for s in services if s in ['mysql', 'postgresql', 'mongodb', 'redis', 'elastic']]
        if db_services:
            interpretation.append(f"⚠️ Bases de datos expuestas ({', '.join(set(db_services))}) — riesgo de fuga de información.")
    
    # Análisis SSL
    if report.ssl:
        if report.ssl.expires_in_days < 30:
            interpretation.append(f"⚠️ Certificado SSL próximo a expirar ({report.ssl.expires_in_days} días restantes).")
        elif report.ssl.expires_in_days < 90:
            interpretation.append(f"• Certificado SSL con expiración en {report.ssl.expires_in_days} días — programar renovación.")
        else:
            interpretation.append("✅ Certificado SSL vigente y con validez extendida.")
    
    # Análisis de subdominios
    if report.subdomains:
        live_subs = [s for s in report.subdomains if s.ip]
        interpretation.append(f"• Se descubrieron {len(live_subs)} subdominios activos — ampliar superficie de monitoreo.")
    
    # Resumen de riesgo
    crit_count = sum(1 for sev, _ in report.ssl.findings if sev == SEV_CRIT) if report.ssl else 0
    if crit_count > 0:
        interpretation.append("🔴 RIESGO CRÍTICO: Se requieren acciones inmediatas en configuración SSL/TLS.")
    elif len(open_ports) > 10:
        interpretation.append("🟡 RIESGO ALTO: Amplia superficie de ataque por cantidad de puertos abiertos.")
    elif len(open_ports) > 5:
        interpretation.append("🟡 RIESGO MODERADO: Revisar necesidad de todos los puertos abiertos.")
    else:
        interpretation.append("🟢 RIESGO BAJO: Superficie de ataque controlada y configuración adecuada.")
    
    return "\n".join(interpretation)


def _build_pdf_professional(report: ReconReport, output_path: Path) -> None:
    """Genera PDF profesional con ReportLab v0.2 - incluye alcance, interpretación y pie corporativo"""
    
    class NumberedCanvas(canvas.Canvas):
        def __init__(self, *args, **kwargs):
            canvas.Canvas.__init__(self, *args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            num_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self.draw_page_number(num_pages)
                self.draw_footer()
                canvas.Canvas.showPage(self)
            canvas.Canvas.save(self)

        def draw_page_number(self, page_count):
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.grey)
            self.drawRightString(19*cm, 0.8*cm, f"Página {self._pageNumber} de {page_count}")

        def draw_footer(self):
            """Pie corporativo en todas las páginas"""
            self.setFont("Helvetica", 7)
            self.setFillColor(colors.HexColor('#718096'))
            self.drawString(2*cm, 0.8*cm, f"{APP_NAME} v{APP_VERSION}")
            self.drawCentredString(10.5*cm, 0.8*cm, "Uso exclusivo para auditorías autorizadas")
            self.drawRightString(19*cm, 0.8*cm, datetime.datetime.now().strftime("%Y-%m-%d"))

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        topMargin=2.5*cm,
        bottomMargin=2*cm,
        leftMargin=2*cm,
        rightMargin=2*cm,
        title=f"Auditoría - {report.target}",
        author=APP_NAME
    )
    
    styles = getSampleStyleSheet()
    
    styles.add(ParagraphStyle(name='CustomTitle', parent=styles['Heading1'], fontSize=22, textColor=colors.HexColor('#1a365d'), alignment=TA_CENTER, spaceAfter=20))
    styles.add(ParagraphStyle(name='CustomSubtitle', parent=styles['Normal'], fontSize=12, textColor=colors.HexColor('#4a5568'), alignment=TA_CENTER, spaceAfter=30))
    styles.add(ParagraphStyle(name='CustomSection', parent=styles['Heading2'], fontSize=14, textColor=colors.HexColor('#2b6cb0'), spaceBefore=15, spaceAfter=8))
    styles.add(ParagraphStyle(name='CustomInterpretation', parent=styles['Normal'], fontSize=10, leftIndent=15, spaceAfter=6, textColor=colors.HexColor('#2d3748')))
    
    story = []
    
    # ========== PORTADA ==========
    story.append(Spacer(1, 4*cm))
    story.append(Paragraph(f"{APP_NAME}", styles['CustomTitle']))
    story.append(Paragraph("REPORTE DE AUDITORÍA DE SEGURIDAD", styles['CustomTitle']))
    story.append(Paragraph(f"v{APP_VERSION}", styles['CustomSubtitle']))
    story.append(Spacer(1, 1*cm))
    story.append(Paragraph(f"<b>Target:</b> {report.target}", styles['CustomSubtitle']))
    story.append(Paragraph(f"<b>Fecha:</b> {report.timestamp}", styles['CustomSubtitle']))
    story.append(Spacer(1, 2*cm))
    
    # ========== ALCANCE ==========
    story.append(Paragraph("Alcance", styles['CustomSection']))
    alcance_text = f"""
    Este análisis fue realizado sobre el dominio:<br/>
    <b>{report.target}</b><br/><br/>
    La evaluación incluyó:
    <br/>• Descubrimiento de puertos TCP (top 28 puertos comunes)
    <br/>• Enumeración de subdominios (crt.sh + fuerza bruta)
    <br/>• Análisis SSL/TLS (certificado y configuración)
    <br/>• Revisión básica de exposición de servicios
    """
    story.append(Paragraph(alcance_text, styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    
    # ========== TABLA DE MÉTRICAS CON COLORES VISUALES ==========
    open_ports = [r for r in report.ports if r.state == "open"]
    crit_count = sum(1 for sev, _ in report.ssl.findings if sev == SEV_CRIT) if report.ssl else 0
    
    def get_severity_icon(severity):
        if severity == "Crítico":
            return "🔴 Crítico"
        elif severity == "Alto":
            return "🟠 Alto"
        elif severity == "Medio":
            return "🟡 Medio"
        elif severity == "Bajo":
            return "🟢 Bajo"
        return "⚪ Info"
    
    metrics = [
        ["Métrica", "Valor", "Severidad"],
        ["Puertos abiertos", str(len(open_ports)), get_severity_icon("Crítico" if len(open_ports) > 10 else "Alto" if len(open_ports) > 5 else "Medio" if len(open_ports) > 0 else "Bajo")],
        ["Subdominios", str(len(report.subdomains)), "⚪ Info"],
        ["Hallazgos críticos SSL", str(crit_count), get_severity_icon("Crítico" if crit_count > 0 else "Bajo")],
    ]
    
    t = Table(metrics, colWidths=[5*cm, 4*cm, 5*cm])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2b6cb0')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('BACKGROUND', (0, 1), (0, -1), colors.HexColor('#f7fafc')),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
    ]))
    
    # Colorear celdas de severidad con fondos
    for row in range(1, len(metrics)):
        sev_text = metrics[row][2]
        if "🔴" in sev_text:
            color = colors.HexColor('#c53030')
        elif "🟠" in sev_text:
            color = colors.HexColor('#dd6b20')
        elif "🟡" in sev_text:
            color = colors.HexColor('#ecc94b')
        elif "🟢" in sev_text:
            color = colors.HexColor('#38a169')
        else:
            color = colors.HexColor('#a0aec0')
        t.setStyle(TableStyle([('BACKGROUND', (2, row), (2, row), color), ('TEXTCOLOR', (2, row), (2, row), colors.white)]))
    
    story.append(t)
    story.append(PageBreak())
    
    # ========== RESUMEN EJECUTIVO ==========
    story.append(Paragraph("Resumen Ejecutivo", styles['CustomSection']))
    summary = f"""
    Se realizó un análisis de seguridad sobre el objetivo <b>{report.target}</b>. 
    Se identificaron <b>{len(open_ports)} puertos abiertos</b> y <b>{len(report.subdomains)} subdominios</b>.
    """
    if report.ssl:
        if crit_count > 0:
            summary += f" Se encontraron <b>{crit_count} hallazgos de severidad CRÍTICA</b> en la configuración SSL/TLS."
        elif report.ssl.expires_in_days < 30:
            summary += f" El certificado SSL expira en <b>{report.ssl.expires_in_days} días</b>."
        else:
            summary += " La configuración SSL/TLS no presenta hallazgos críticos."
    story.append(Paragraph(summary, styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    
    # ========== INTERPRETACIÓN AUTOMÁTICA ==========
    story.append(Paragraph("Interpretación de Resultados", styles['CustomSection']))
    interpretation = _generate_interpretation(report)
    for line in interpretation.split('\n'):
        if line.strip():
            story.append(Paragraph(line, styles['CustomInterpretation']))
    story.append(Spacer(1, 0.5*cm))
    
    # ========== PUERTOS ==========
    story.append(Paragraph("Análisis de Puertos", styles['CustomSection']))
    if open_ports:
        port_data = [["Puerto", "Servicio", "Banner"]]
        for p in open_ports[:20]:
            port_data.append([str(p.port), p.service, (p.banner or "-")[:40]])
        port_table = Table(port_data, colWidths=[3*cm, 4*cm, 9*cm])
        port_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2b6cb0')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
        ]))
        story.append(port_table)
        
        # Gráfico de barras simple (ASCII)
        story.append(Spacer(1, 0.3*cm))
        total_ports = 1000
        bar_length = int((len(open_ports) / total_ports) * 50) if total_ports > 0 else 0
        bar = "█" * min(bar_length, 50)
        story.append(Paragraph(f"<b>Estadística:</b> Puertos abiertos: {len(open_ports)} / {total_ports} escaneados", styles['Normal']))
        story.append(Paragraph(f"<font face='Courier'>{bar}</font>", styles['Normal']))
    else:
        story.append(Paragraph("No se encontraron puertos abiertos.", styles['Normal']))
    
    # ========== SUBDOMINIOS ==========
    if report.subdomains:
        story.append(Spacer(1, 0.5*cm))
        story.append(Paragraph("Subdominios Identificados", styles['CustomSection']))
        sub_data = [["Hostname", "IP"]]
        for s in report.subdomains[:20]:
            sub_data.append([s.hostname, s.ip or "No resuelto"])
        sub_table = Table(sub_data, colWidths=[8*cm, 8*cm])
        sub_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2b6cb0')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
        ]))
        story.append(sub_table)
    
    # ========== SSL ==========
    if report.ssl:
        story.append(Spacer(1, 0.5*cm))
        story.append(Paragraph("Análisis SSL/TLS", styles['CustomSection']))
        ssl = report.ssl
        ssl_data = [
            ["Parámetro", "Valor"],
            ["Host", f"{ssl.host}:{ssl.port}"],
            ["Expiración", f"{ssl.expires_on} ({ssl.expires_in_days} días)"],
            ["Emisor", ssl.issuer],
        ]
        ssl_table = Table(ssl_data, colWidths=[5*cm, 11*cm])
        ssl_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#edf2f7')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(ssl_table)
        
        if ssl.findings:
            story.append(Spacer(1, 0.3*cm))
            story.append(Paragraph("<b>Hallazgos de seguridad:</b>", styles['Normal']))
            for sev, msg in ssl.findings:
                if sev == SEV_CRIT:
                    color = "#c53030"
                    icon = "🔴"
                elif sev == SEV_WARN:
                    color = "#dd6b20"
                    icon = "🟡"
                else:
                    color = "#38a169"
                    icon = "🟢"
                story.append(Paragraph(f"{icon} <font color='{color}'><b>{sev.upper()}:</b></font> {msg}", styles['Normal']))
    
    # ========== CONCLUSIONES ==========
    story.append(PageBreak())
    story.append(Paragraph("Conclusiones y Recomendaciones", styles['CustomSection']))
    
    risk_score = 0
    if len(open_ports) > 10:
        risk_score += 3
        story.append(Paragraph("🔴 ALTO RIESGO: Múltiples puertos abiertos (>10) incrementan la superficie de ataque.", styles['Normal']))
    elif len(open_ports) > 5:
        risk_score += 2
        story.append(Paragraph(f"🟡 RIESGO MODERADO: Superficie de ataque considerable con {len(open_ports)} puertos.", styles['Normal']))
    elif len(open_ports) > 0:
        risk_score += 1
        story.append(Paragraph(f"🟢 BUENA PRÁCTICA: Superficie de ataque reducida con solo {len(open_ports)} puertos.", styles['Normal']))
    
    if report.ssl:
        if crit_count > 0:
            risk_score += 3
            story.append(Paragraph(f"🔴 CRÍTICO: {crit_count} hallazgos graves en configuración SSL/TLS requieren acción inmediata.", styles['Normal']))
        elif report.ssl.expires_in_days < 30:
            risk_score += 1
            story.append(Paragraph(f"🟡 ATENCIÓN: Certificado SSL expira en {report.ssl.expires_in_days} días.", styles['Normal']))
        else:
            story.append(Paragraph("🟢 SATISFACTORIO: Configuración SSL/TLS sin hallazgos críticos.", styles['Normal']))
    
    if risk_score <= 2:
        risk_text = "BAJO"
        risk_color = "#38a169"
        risk_icon = "🟢"
    elif risk_score <= 4:
        risk_text = "MEDIO"
        risk_color = "#ecc94b"
        risk_icon = "🟡"
    elif risk_score <= 6:
        risk_text = "ALTO"
        risk_color = "#dd6b20"
        risk_icon = "🟠"
    else:
        risk_text = "CRÍTICO"
        risk_color = "#c53030"
        risk_icon = "🔴"
    
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph(f"{risk_icon} <b><font color='{risk_color}'>NIVEL DE RIESGO GENERAL: {risk_text}</font></b>", styles['Normal']))
    story.append(Spacer(1, 1*cm))
    story.append(Paragraph("<i>Este reporte ha sido generado automáticamente. Se recomienda validación manual de hallazgos críticos.</i>", styles['Normal']))
    
    doc.build(story, canvasmaker=NumberedCanvas)
    log.info(f"✅ PDF profesional v0.2 generado: {output_path}")


def generate(report: ReconReport, fmt: str = "both") -> Path:
    """Genera reporte en formato solicitado."""
    REPORTS.mkdir(exist_ok=True)
    
    safe_target = report.target.replace(".", "_").replace("/", "_")
    date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"auditoria_{safe_target}_{date_str}"
    
    md_content = _build_markdown(report)
    output_path = REPORTS / f"{base_name}.md"
    
    if fmt in ("markdown", "both"):
        output_path.write_text(md_content, encoding="utf-8")
        log.info(f"✅ Markdown: {output_path}")
    
    if fmt in ("pdf", "both"):
        pdf_path = REPORTS / f"{base_name}.pdf"
        try:
            _build_pdf_professional(report, pdf_path)
            log.info(f"✅ PDF profesional: {pdf_path}")
        except Exception as e:
            log.error(f"❌ Error PDF: {e}")
            log.info("💡 ReportLab requiere: pip install reportlab")
    
    return output_path