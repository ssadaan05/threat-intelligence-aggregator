import csv
import json

from modules.ioc_exporter import (
    export_iocs_csv,
    export_iocs_json,
)


def sample_records():
    return [
        {
            "indicator": "192.0.2.10",
            "type": "ip",
            "sources": ["Sample-Feed-1", "Sample-Feed-3"],
            "confidence": 80,
            "risk_score": 68,
            "risk_level": "Medium",
        }
    ]


def test_export_iocs_csv(tmp_path):
    output_file = tmp_path / "normalized_iocs.csv"

    result = export_iocs_csv(sample_records(), str(output_file))

    assert result is True
    assert output_file.exists()

    with open(output_file, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["indicator"] == "192.0.2.10"
    assert rows[0]["sources"] == "Sample-Feed-1, Sample-Feed-3"
    assert rows[0]["risk_score"] == "68"


def test_export_iocs_json(tmp_path):
    output_file = tmp_path / "normalized_iocs.json"

    result = export_iocs_json(sample_records(), str(output_file))

    assert result is True
    assert output_file.exists()

    with open(output_file, encoding="utf-8") as file:
        records = json.load(file)

    assert records == sample_records()


def test_export_empty_records_to_csv(tmp_path):
    output_file = tmp_path / "empty.csv"

    result = export_iocs_csv([], str(output_file))

    assert result is False
    assert not output_file.exists()


def test_export_empty_records_to_json(tmp_path):
    output_file = tmp_path / "empty.json"

    result = export_iocs_json([], str(output_file))

    assert result is True
    assert json.loads(output_file.read_text()) == []
