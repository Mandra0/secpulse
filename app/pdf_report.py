"""Executive PDF audit report generator using ReportLab."""

from __future__ import annotations

import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

INK = colors.HexColor("#111827")
MUTED = colors.HexColor("#4B5563")
BORDER = colors.HexColor("#E5E7EB")
PASS_C = colors.HexColor("#0F766E")
WARN_C = colors.HexColor("#B45309")
FAIL_C = colors.HexColor("#B91C1C")


def render_pdf_bytes(report: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=f"SecPulse Security Audit - {report.get('domain', '')}",
    )

    h1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=INK)
    sub = ParagraphStyle("sub", fontName="Helvetica", fontSize=9, leading=13, textColor=MUTED)
    h2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=INK, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("body", fontName="Helvetica", fontSize=8.8, leading=12.5, textColor=INK)

    story = [
        Paragraph("SecPulse Security Audit Report", h1),
        Paragraph(
            f"Target: <b>{report.get('url')}</b> &nbsp;|&nbsp; Scanned: {report.get('scanned_at', '')[:19]} UTC",
            sub,
        ),
        Spacer(1, 6),
        HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceAfter=8),
    ]

    summary_rows = [
        ["Overall Grade", "Score", "HTTP Status", "Latency", "Pass / Warn / Fail"],
        [
            str(report.get("grade", "-")),
            f"{report.get('score', 0)} / 100",
            str(report.get("status_code", "-")),
            f"{report.get('elapsed_ms', 0)} ms",
            f"{report['counts']['pass']} / {report['counts']['warn']} / {report['counts']['fail']}",
        ],
    ]
    stbl = Table(summary_rows, colWidths=[30 * mm, 28 * mm, 28 * mm, 28 * mm, 64 * mm])
    stbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F3F4F6")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.8),
                ("TEXTCOLOR", (0, 0), (-1, -1), INK),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(stbl)
    story.append(Paragraph("Detailed Findings", h2))

    rows = [["Status", "Category", "Check & Detail", "Pts"]]
    for f in report.get("findings", []):
        st = f["status"].upper()
        c_hex = "#0F766E" if st == "PASS" else ("#B45309" if st == "WARN" else "#B91C1C")
        rows.append(
            [
                Paragraph(f'<font color="{c_hex}"><b>{st}</b></font>', body),
                Paragraph(f["category"], body),
                Paragraph(f"<b>{f['title']}</b><br/>{f['detail']}", body),
                Paragraph(f"{f['points']}/{f['max_points']}", body),
            ]
        )

    ftbl = Table(rows, colWidths=[18 * mm, 34 * mm, 108 * mm, 18 * mm], repeatRows=1)
    ftbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F3F4F6")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(ftbl)

    doc.build(story)
    return buf.getvalue()
