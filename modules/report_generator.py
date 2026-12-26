
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter
from xml.sax.saxutils import escape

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
    PageBreak,
)


# --------------------------------------------------
# REPORT DESIGN
# --------------------------------------------------

NAVY = colors.HexColor("#172B3A")
BLUE = colors.HexColor("#263F55")
LIGHT_BLUE = colors.HexColor("#EAF0F5")
GRID = colors.HexColor("#CBD5DF")
TEXT = colors.HexColor("#263238")
MUTED = colors.HexColor("#52616B")

RISK_COLORS = {
    "High": colors.HexColor("#FCE4E4"),
    "Medium": colors.HexColor("#FFF1D6"),
    "Low": colors.HexColor("#E3F2E8"),
    "Unknown": colors.HexColor("#ECEFF1"),
}


def generate_pdf_report(
    records,
    output_path="output/reports/threat_intelligence_report.pdf"
):
    """Generate a detailed two-page threat intelligence PDF report."""

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    records = list(records)

    page_width, page_height = landscape(A4)

    document = SimpleDocTemplate(
        str(output_file),
        pagesize=landscape(A4),
        rightMargin=10 * mm,
        leftMargin=10 * mm,
        topMargin=7 * mm,
        bottomMargin=13 * mm,
    )

    usable_width = page_width - 26 * mm

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=23,
        textColor=colors.white,
        alignment=TA_CENTER,
    )

    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#DCE6EE"),
        alignment=TA_CENTER,
    )

    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=9.5,
        leading=11,
        textColor=NAVY,
        spaceBefore=3,
        spaceAfter=2,
    )

    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["BodyText"],
        fontSize=7,
        leading=8,
        textColor=TEXT,
        wordWrap="CJK",
    )

    header_style = ParagraphStyle(
        "TableHeader",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    small_style = ParagraphStyle(
        "SmallText",
        parent=styles["BodyText"],
        fontSize=7,
        leading=8,
        textColor=TEXT,
    )

    note_style = ParagraphStyle(
        "NoteText",
        parent=small_style,
        fontSize=6,
        leading=6.5,
        spaceBefore=0,
        spaceAfter=0,
    )

    story = []

    # --------------------------------------------------
    # DATA ANALYSIS
    # --------------------------------------------------

    total_indicators = len(records)

    risk_counts = Counter(
        record.get("risk_level", "Unknown")
        for record in records
    )

    type_counts = Counter(
        str(record.get("type", "unknown")).lower()
        for record in records
    )

    feed_counts = Counter()

    for record in records:
        sources = record.get("sources", [])

        if isinstance(sources, str):
            sources = [sources]

        for source in set(map(str, sources)):
            feed_counts[source] += 1

    correlated_records = [
        record for record in records
        if len(set(map(str, record.get("sources", [])))) > 1
    ]

    high_risk_records = [
        record for record in records
        if record.get("risk_level") == "High"
    ]

    medium_risk_records = [
        record for record in records
        if record.get("risk_level") == "Medium"
    ]

    low_risk_records = [
        record for record in records
        if record.get("risk_level") == "Low"
    ]

    unknown_risk_records = [
        record for record in records
        if record.get("risk_level", "Unknown") == "Unknown"
    ]

    # --------------------------------------------------
    # REUSABLE TABLE STYLES
    # --------------------------------------------------

    def apply_table_style(table, header=True):
        commands = [
            ("GRID", (0, 0), (-1, -1), 0.4, GRID),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]

        if header:
            commands.append(
                ("BACKGROUND", (0, 0), (-1, 0), BLUE)
            )

        if len(table._cellvalues) > 1:
            commands.append(
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [colors.white, LIGHT_BLUE],
                )
            )

        table.setStyle(TableStyle(commands))

    def make_section(title):
        return Paragraph(title, section_style)

    # --------------------------------------------------
    # PAGE 1: THREAT INTELLIGENCE OVERVIEW
    # --------------------------------------------------

    generated_at = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    header = Table(
        [
            [Paragraph("THREAT INTELLIGENCE REPORT", title_style)],
            [
                Paragraph(
                    f"Generated on: {generated_at}",
                    subtitle_style,
                )
            ],
        ],
        colWidths=[usable_width],
    )

    header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 2),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
    ]))

    story.append(header)
    story.append(Spacer(1, 5))

    # Executive summary

    story.append(make_section("1. Executive Summary"))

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
        colWidths=[65 * mm, 28 * mm],
    )

    apply_table_style(summary_table)

    # Risk distribution

    story.append(make_section("2. Risk Distribution"))

    risk_data = [
        ["Risk Level", "Indicators"],
        ["High", str(risk_counts.get("High", 0))],
        ["Medium", str(risk_counts.get("Medium", 0))],
        ["Low", str(risk_counts.get("Low", 0))],
        ["Unknown", str(risk_counts.get("Unknown", 0))],
    ]

    risk_table = Table(
        risk_data,
        colWidths=[65 * mm, 28 * mm],
    )

    risk_style = [
        ("BACKGROUND", (0, 0), (-1, 0), BLUE),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]

    for row, level in enumerate(
        ["High", "Medium", "Low", "Unknown"], start=1
    ):
        risk_style.append(
            ("BACKGROUND", (0, row), (-1, row), RISK_COLORS[level])
        )

    risk_table.setStyle(TableStyle(risk_style))

    summary_layout = Table(
        [[summary_table, risk_table]],
        colWidths=[usable_width / 2, usable_width / 2],
    )

    summary_layout.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))

    story.append(summary_layout)
    story.append(Spacer(1, 5))

    # IOC type distribution

    story.append(make_section("3. IOC Type Distribution"))

    type_order = ["ip", "domain", "url", "email", "hash", "unknown"]

    type_data = [["Indicator Type", "Count"]]

    for indicator_type in type_order:
        if type_counts.get(indicator_type, 0) > 0:
            type_data.append([
                indicator_type.upper(),
                str(type_counts[indicator_type]),
            ])

    type_table = Table(
        type_data,
        colWidths=[65 * mm, 28 * mm],
    )

    apply_table_style(type_table)

    # Feed contribution analysis

    story.append(make_section("4. Feed Contribution Analysis"))

    feed_data = [["Feed Source", "Unique Indicators"]]

    for source, count in feed_counts.most_common():
        feed_data.append([
            Paragraph(escape(source), cell_style),
            str(count),
        ])

    if not feed_counts:
        feed_data.append(["No feed sources available", "0"])

    feed_table = Table(
        feed_data,
        colWidths=[65 * mm, 28 * mm],
    )

    apply_table_style(feed_table)

    analysis_layout = Table(
        [[type_table, feed_table]],
        colWidths=[usable_width / 2, usable_width / 2],
    )

    analysis_layout.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))

    story.append(analysis_layout)
    story.append(Spacer(1, 5))

    # Cross-feed correlation

    story.append(make_section("5. Cross-Feed Correlation Analysis"))

    correlation_text = (
        f"<b>{len(correlated_records)}</b> of "
        f"<b>{total_indicators}</b> unique indicators appear in "
        "more than one source feed. These records have been "
        "identified through source aggregation during deduplication."
    )

    story.append(Paragraph(correlation_text, small_style))
    story.append(Spacer(1, 4))

    # Key findings

    story.append(make_section("6. Key Findings"))

    if total_indicators:
        findings = [
            f"Total of {total_indicators} unique indicators were "
            "processed by the pipeline.",

            f"{risk_counts.get('High', 0)} High, "
            f"{risk_counts.get('Medium', 0)} Medium, "
            f"{risk_counts.get('Low', 0)} Low and "
            f"{risk_counts.get('Unknown', 0)} Unknown risk indicators "
            "were identified.",

            f"{len(correlated_records)} indicators appeared in "
            "multiple source feeds.",

            f"{len(feed_counts)} distinct feed sources contributed "
            "to the collected records.",
        ]
    else:
        findings = ["No indicators were available for analysis."]

    findings_data = [
        [Paragraph(f"• {escape(item)}", small_style)]
        for item in findings
    ]

    findings_table = Table(
        findings_data,
        colWidths=[usable_width],
    )

    findings_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BLUE),
        ("BOX", (0, 0), (-1, -1), 0.5, GRID),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))

    story.append(findings_table)

    # Intentional page break

    story.append(PageBreak())

    # --------------------------------------------------
    # PAGE 2: DETAILED IOC ANALYSIS
    # --------------------------------------------------

    page2_title_style = ParagraphStyle(
        "PageTwoTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=16,
        leading=19,
        textColor=NAVY,
        alignment=TA_CENTER,
    )

    story.append(
        Paragraph("DETAILED IOC ANALYSIS", page2_title_style)
    )

    page2_subtitle = ParagraphStyle(
        "PageTwoSubtitle",
        parent=subtitle_style,
        textColor=MUTED,
    )

    story.append(
        Paragraph(
            "Indicator records, risk assessment and methodology",
            page2_subtitle,
        )
    )

    story.append(Spacer(1, 2))

    # Complete IOC table

    story.append(make_section("7. Indicator Details"))

    table_data = [[
        Paragraph("Indicator", header_style),
        Paragraph("Type", header_style),
        Paragraph("Sources", header_style),
        Paragraph("Confidence", header_style),
        Paragraph("Risk Score", header_style),
        Paragraph("Risk Level", header_style),
    ]]

    for record in records:
        indicator = Paragraph(
            escape(str(record.get("indicator", "N/A"))),
            cell_style,
        )

        sources = record.get("sources", [])

        if isinstance(sources, str):
            sources = [sources]

        sources_text = ", ".join(map(str, sources))

        confidence = record.get("confidence")

        if confidence is None:
            confidence = "Not provided"

        table_data.append([
            indicator,
            Paragraph(
                escape(str(record.get("type", "unknown"))),
                cell_style,
            ),
            Paragraph(
                escape(sources_text or "Not provided"),
                cell_style,
            ),
            Paragraph(escape(str(confidence)), cell_style),
            Paragraph(
                escape(f"{record.get('risk_score', 0)}/100"),
                cell_style,
            ),
            Paragraph(
                escape(str(record.get("risk_level", "Unknown"))),
                cell_style,
            ),
        ])

    details_table = Table(
        table_data,
        colWidths=[
            65 * mm,
            19 * mm,
            76 * mm,
            31 * mm,
            30 * mm,
            35 * mm,
        ],
        repeatRows=1,
        hAlign="LEFT",
    )

    details_style = [
        ("BACKGROUND", (0, 0), (-1, 0), BLUE),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]

    for row, record in enumerate(records, start=1):
        level = str(record.get("risk_level", "Unknown"))

        background = RISK_COLORS.get(
            level,
            RISK_COLORS["Unknown"],
        )

        details_style.append(
            ("BACKGROUND", (0, row), (-1, row), background)
        )

    details_table.setStyle(TableStyle(details_style))

    story.append(details_table)
    story.append(Spacer(1, 2))

    # Highest-risk indicators

    story.append(make_section("8. Highest-Risk Indicators"))

    sorted_records = sorted(
        records,
        key=lambda item: item.get("risk_score", 0)
        if isinstance(item.get("risk_score", 0), (int, float))
        else 0,
        reverse=True,
    )

    top_records = sorted_records[:3]

    top_data = [[
        Paragraph("Indicator", header_style),
        Paragraph("Risk Score", header_style),
        Paragraph("Risk Level", header_style),
    ]]

    for record in top_records:
        top_data.append([
            Paragraph(
                escape(str(record.get("indicator", "N/A"))),
                cell_style,
            ),
            f"{record.get('risk_score', 0)}/100",
            str(record.get("risk_level", "Unknown")),
        ])

    if not top_records:
        top_data.append(["No indicators available", "-", "-"])

    top_table = Table(
        top_data,
        colWidths=[150 * mm, 45 * mm, 61 * mm],
    )

    apply_table_style(top_table)

    story.append(top_table)
    story.append(Spacer(1, 2))

    # Risk scoring methodology

    story.append(make_section("9. Risk Scoring Methodology"))

    risk_method = (
        "The project uses an illustrative, project-defined risk "
        "prioritization model. The score combines three components:"
    )

    story.append(Paragraph(risk_method, small_style))
    story.append(Spacer(1, 1))

    scoring_data = [
        ["Component", "Contribution"],
        ["Source Confidence", "Up to 60 points"],
        ["Unique Source Count", "Up to 30 points"],
        ["Malicious Category", "10 points when applicable"],
        ["Maximum Risk Score", "100 points"],
    ]

    scoring_table = Table(
        scoring_data,
        colWidths=[120 * mm, 120 * mm],
    )

    apply_table_style(scoring_table)

    story.append(scoring_table)
    story.append(Spacer(1, 2))

    thresholds = (
        "<b>Risk classification:</b> High = 75–100, "
        "Medium = 40–74, Low = 0–39. "
        "These thresholds are defined by this project and are "
        "not an industry-standard scoring system."
    )

    story.append(Paragraph(thresholds, note_style))
    story.append(Spacer(1, 2))

    # Normalization and deduplication

    story.append(
        make_section("10. Normalization and Deduplication")
    )

    normalization_text = (
        "Indicators are normalized before deduplication. Domain names, "
        "email addresses and hashes are converted to lowercase. "
        "URL hostnames and schemes are normalized. Duplicate records "
        "are grouped using indicator type and normalized indicator. "
        "Source information is retained, and the highest valid "
        "reported confidence is used as the aggregation value."
    )

    story.append(Paragraph(normalization_text, small_style))
    story.append(Spacer(1, 2))

    # Analyst recommendations

    story.append(
        make_section("11. Analyst Recommendations")
    )

    recommendations = [
        "Validate indicators against trusted threat intelligence sources.",
        "Review source reliability and confidence before making decisions.",
        "Investigate correlated indicators in their relevant security context.",
        "Check timestamps, reputation and supporting evidence before blocking.",
        "Require analyst approval before adding indicators to production blocklists.",
    ]

    recommendation_data = [
        [Paragraph(f"• {escape(item)}", small_style)]
        for item in recommendations
    ]

    recommendation_table = Table(
        recommendation_data,
        colWidths=[usable_width],
    )

    recommendation_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BLUE),
        ("BOX", (0, 0), (-1, -1), 0.5, GRID),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))

    story.append(recommendation_table)

    # Disclaimer

    disclaimer_heading_style = ParagraphStyle(
        "DisclaimerHeading",
        parent=section_style,
        fontSize=8.5,
        leading=9,
        spaceBefore=0,
        spaceAfter=1,
    )

    story.append(
        Paragraph("12. Methodology and Disclaimer", disclaimer_heading_style)
    )

    disclaimer = (
        "This educational report uses synthetic sample data, not confirmed "
        "malicious indicators. Documentation IP ranges and reserved .test "
        "domains are not evidence of active threats. Source confidence is "
        "not verified truth, and multiple feed appearances do not prove "
        "maliciousness. Risk scoring and confidence aggregation are "
        "project-defined, not industry standards. Hash format checks do "
        "not establish file reputation. Independently validate all findings "
        "before operational use."
    )

    story.append(Paragraph(disclaimer, note_style))

    # --------------------------------------------------
    # PAGE FOOTER
    # --------------------------------------------------

    def add_page_number(canvas, doc):
        canvas.saveState()

        canvas.setStrokeColor(GRID)
        canvas.setLineWidth(0.5)

        canvas.line(
            13 * mm,
            13 * mm,
            page_width - 13 * mm,
            13 * mm,
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)

        canvas.drawString(
            13 * mm,
            8 * mm,
            "CONFIDENTIALITY: EDUCATIONAL PROJECT REPORT",
        )

        canvas.drawRightString(
            page_width - 13 * mm,
            8 * mm,
            f"Threat Intelligence Aggregator | Page {doc.page}",
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number,
    )

    print(
        f"\nPDF report generated successfully: {output_file}"
    )

    return str(output_file)
