import backend.pdf_report as pdf_report


def test_pdf_presents_unknown_as_not_checked_and_counts_it(monkeypatch):
    paragraph_texts = []
    table_data = []
    real_paragraph = pdf_report.Paragraph
    real_table = pdf_report.Table

    def capture_paragraph(text, style):
        paragraph_texts.append(str(text))
        return real_paragraph(text, style)

    def capture_table(data, *args, **kwargs):
        table_data.append(data)
        return real_table(data, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "Paragraph", capture_paragraph)
    monkeypatch.setattr(pdf_report, "Table", capture_table)

    report = {
        "hostname": "edge-router",
        "vendor": "cisco",
        "score": 50.0,
        "compliant": False,
        "findings": [
            {"rule_id": "PASS-1", "rule": "Passed control", "status": "PASS", "severity": "LOW"},
            {"rule_id": "FAIL-1", "rule": "Failed control", "status": "FAIL", "severity": "HIGH"},
            {"rule_id": "UNKNOWN-1", "rule": "Undetermined control", "status": "UNKNOWN", "severity": "MEDIUM"},
        ],
    }

    pdf = pdf_report.generate_pdf_report(report).getvalue()

    assert pdf.startswith(b"%PDF-")
    assert any("<b>Status:</b> NOT CHECKED" in text for text in paragraph_texts)
    assert not any("<b>Status:</b> UNKNOWN" in text for text in paragraph_texts)
    assert ["Not Checked", "1"] in table_data[1]
