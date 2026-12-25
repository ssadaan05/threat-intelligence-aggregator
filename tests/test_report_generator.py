from modules.report_generator import generate_pdf_report


def test_generate_pdf_report_creates_file(tmp_path):
    records = [
        {
            "indicator": "192.0.2.10",
            "type": "ip",
            "sources": ["Sample-Feed-1"],
            "confidence": 80,
            "risk_score": 58,
            "risk_level": "Medium",
        }
    ]

    output_file = tmp_path / "test_report.pdf"

    result = generate_pdf_report(records, output_file)

    assert output_file.exists()
    assert output_file.stat().st_size > 0
    assert result == str(output_file)


def test_generate_pdf_report_with_empty_records(tmp_path):
    output_file = tmp_path / "empty_report.pdf"

    generate_pdf_report([], output_file)

    assert output_file.exists()
    assert output_file.stat().st_size > 0
