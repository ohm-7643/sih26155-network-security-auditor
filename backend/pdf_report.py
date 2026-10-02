from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)


def generate_pdf_report(report: dict) -> BytesIO:
    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "TitleCustom",
        parent=styles["Title"],
        fontSize=20,
        alignment=TA_CENTER,
        spaceAfter=20,
    )

    heading_style = ParagraphStyle(
        "HeadingCustom",
        parent=styles["Heading2"],
        fontSize=14,
        spaceBefore=12,
        spaceAfter=8,
    )

    body_style = ParagraphStyle(
        "BodyCustom",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12,
    )

    story = []

    # Title
    story.append(
        Paragraph(
            "Network Security Compliance Audit Report",
            title_style,
        )
    )

    story.append(
        Paragraph(
            "SIH26155 — AI-Driven Multi-Vendor Network Security Compliance Auditor",
            body_style,
        )
    )

    story.append(Spacer(1, 15))

    # Device information
    story.append(Paragraph("Device Information", heading_style))

    device_data = [
        ["Hostname", str(report.get("hostname", "Unknown"))],
        ["Vendor", str(report.get("vendor", "Unknown")).upper()],
        ["Framework", str(report.get("framework", "CIS Network Security Baseline"))],
        ["Compliance Score", f"{report.get('score', 0)}%"],
        [
            "Overall Status",
            "COMPLIANT" if report.get("compliant") else "NON-COMPLIANT",
        ],
    ]

    device_table = Table(device_data, colWidths=[140, 350])

    device_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8F0F7")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )

    story.append(device_table)
    story.append(Spacer(1, 15))

    # Summary
    findings = report.get("findings", [])

    passed = sum(
        1 for finding in findings if finding.get("status") == "PASS"
    )
    failed = sum(
        1 for finding in findings if finding.get("status") == "FAIL"
    )
    not_checked = sum(
        1 for finding in findings if finding.get("status") == "UNKNOWN"
    )

    story.append(Paragraph("Audit Summary", heading_style))

    summary_data = [
        ["Total Controls", str(len(findings))],
        ["Passed", str(passed)],
        ["Failed", str(failed)],
        ["Not Checked", str(not_checked)],
    ]

    summary_table = Table(summary_data, colWidths=[200, 100])

    summary_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F2F2F2")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )

    story.append(summary_table)
    story.append(Spacer(1, 15))

    # Findings
    story.append(Paragraph("Compliance Findings", heading_style))

    for finding in findings:
        status = finding.get("status", "UNKNOWN")
        if status == "UNKNOWN":
            status = "NOT CHECKED"
        severity = finding.get("severity", "UNKNOWN")

        story.append(
            Paragraph(
                f"<b>{finding.get('rule_id', 'N/A')} — "
                f"{finding.get('rule', 'Security Control')}</b>",
                body_style,
            )
        )

        story.append(
            Paragraph(
                f"<b>Status:</b> {status} &nbsp;&nbsp; "
                f"<b>Severity:</b> {severity}",
                body_style,
            )
        )

        story.append(
            Paragraph(
                f"<b>Message:</b> {finding.get('message', 'N/A')}",
                body_style,
            )
        )

        story.append(
            Paragraph(
                f"<b>Evidence:</b> {finding.get('evidence', 'N/A')}",
                body_style,
            )
        )

        story.append(
            Paragraph(
                f"<b>Recommendation:</b> "
                f"{finding.get('recommendation', 'N/A')}",
                body_style,
            )
        )

        cli = finding.get("cli_remediation")

        if cli:
            story.append(
                Paragraph(
                    f"<b>CLI Remediation:</b> {cli}",
                    body_style,
                )
            )

        story.append(Spacer(1, 12))

    # Footer / disclaimer
    story.append(PageBreak())

    story.append(
        Paragraph(
            "Remediation & Action Plan",
            heading_style,
        )
    )

    story.append(
        Paragraph(
            "Prioritize CRITICAL and HIGH severity findings first. "
            "Apply the provided device-specific CLI remediation, "
            "then rerun the audit to verify compliance.",
            body_style,
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "<b>Prototype Notice:</b> The current implementation uses a "
            "custom network security baseline inspired by established "
            "security guidance. It is not a certified full CIS Benchmark "
            "or NIST compliance assessment.",
            body_style,
        )
    )

    doc.build(story)

    buffer.seek(0)
    return buffer
