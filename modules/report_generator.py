from datetime import datetime, timezone
from pathlib import Path
from collections import Counter

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


def generate_pdf_report(
    records,
    output_path="output/reports/threat_intelligence_report.pdf"
):
    """Generate a PDF report from scored IOC records."""

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=landscape(A4),
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=20,
        spaceAfter=12,
    )

    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        spaceBefore=12,
        spaceAfter=8,
    )

    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
        wordWrap="CJK",
    )

    story = []

    # Report heading
    story.append(
        Paragraph("THREAT INTELLIGENCE REPORT", title_style)
    )

    generated_at = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    story.append(
        Paragraph(f"Generated on: {generated_at}", styles["Normal"])
    )

    story.append(Spacer(1, 12))

    # Summary statistics
    total_indicators = len(records)

    risk_counts = Counter(
        record.get("risk_level", "Unknown")
        for record in records
    )

    story.append(
        Paragraph("1. Executive Summary", section_style)
    )

    summary_data = [
        ["Metric", "Value"],
        ["Total Unique Indicators", str(total_indicators)],
        ["High Risk", str(risk_counts.get("High", 0))],
        ["Medium Risk", str(risk_counts.get("Medium", 0))],
        ["Low Risk", str(risk_counts.get("Low", 0))],
        ["Unknown Risk", str(risk_counts.get("Unknown", 0))],
    ]

    summary_table = Table(
        summary_data,
        colWidths=[65 * mm, 35 * mm],
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263746")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ]))

    story.append(summary_table)
    story.append(Spacer(1, 12))

    # Risk distribution
    story.append(
        Paragraph("2. Risk Distribution", section_style)
    )

    risk_data = [
        ["Risk Level", "Number of Indicators"],
        ["High", str(risk_counts.get("High", 0))],
        ["Medium", str(risk_counts.get("Medium", 0))],
        ["Low", str(risk_counts.get("Low", 0))],
        ["Unknown", str(risk_counts.get("Unknown", 0))],
    ]

    risk_table = Table(
        risk_data,
        colWidths=[65 * mm, 35 * mm],
    )

    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263746")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))

    story.append(risk_table)
    story.append(Spacer(1, 12))

    # Detailed IOC records
    story.append(
        Paragraph("3. Indicator Details", section_style)
    )

    table_data = [[
        "Indicator",
        "Type",
        "Sources",
        "Confidence",
        "Risk Score",
        "Risk Level",
    ]]

    for record in records:
        indicator = Paragraph(
            str(record.get("indicator", "N/A")),
            cell_style,
        )

        sources = Paragraph(
            ", ".join(map(str, record.get("sources", []))),
            cell_style,
        )

        confidence = record.get("confidence")

        if confidence is None:
            confidence = "Not provided"

        table_data.append([
            indicator,
            str(record.get("type", "unknown")),
            sources,
            str(confidence),
            f"{record.get('risk_score', 0)}/100",
            str(record.get("risk_level", "Unknown")),
        ])

    details_table = Table(
        table_data,
        colWidths=[
            75 * mm,
            25 * mm,
            65 * mm,
            30 * mm,
            30 * mm,
            30 * mm,
        ],
        repeatRows=1,
    )

    details_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263746")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ]))

    story.append(details_table)
    story.append(Spacer(1, 15))

    # Methodology disclaimer
    story.append(
        Paragraph("4. Methodology and Disclaimer", section_style)
    )

    disclaimer = (
        "This report is generated by a Python-based educational "
        "Threat Intelligence Aggregator. Risk scores are based on "
        "a project-defined prioritization model and are not an "
        "industry-standard measurement. The highest reported "
        "confidence among duplicate records is retained as a "
        "project-defined aggregation heuristic. Multiple sources "
        "do not independently prove that an indicator is malicious. "
        "Synthetic test indicators are not confirmed threats. "
        "All blocklist outputs require analyst review before use."
    )

    story.append(
        Paragraph(disclaimer, styles["BodyText"])
    )

    def add_page_number(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(
            landscape(A4)[0] - 15 * mm,
            8 * mm,
            f"Page {doc.page}",
        )
        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number,
    )

    print(f"\nPDF report generated successfully: {output_file}")

    return str(output_file)
