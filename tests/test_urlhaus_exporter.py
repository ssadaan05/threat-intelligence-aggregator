import csv
import json

from modules.urlhaus_exporter import (
    export_urlhaus_csv,
    export_urlhaus_json,
)


SAMPLE_RECORDS = [
    {
        "indicator": "http://example.com/malware.exe",
        "type": "url",
        "source": "URLhaus",
        "category": "malware_download",
        "confidence": None,
        "collected_at": "2026-12-28 16:55:26",
        "url_status": "online",
        "tags": "exe",
        "urlhaus_id": "1001",
        "last_online": None,
        "reporter": "test",
        "urlhaus_link": "https://urlhaus.abuse.ch/url/1001/",
    }
]


def test_export_urlhaus_json(tmp_path):
    output_file = tmp_path / "urlhaus" / "records.json"

    result = export_urlhaus_json(
        SAMPLE_RECORDS,
        output_file
    )

    assert result.exists()

    with open(result, encoding="utf-8") as file:
        records = json.load(file)

    assert len(records) == 1
    assert records[0]["source"] == "URLhaus"
    assert records[0]["urlhaus_id"] == "1001"


def test_export_urlhaus_csv(tmp_path):
    output_file = tmp_path / "urlhaus" / "records.csv"

    result = export_urlhaus_csv(
        SAMPLE_RECORDS,
        output_file
    )

    assert result.exists()

    with open(
        result,
        "r",
        encoding="utf-8",
        newline=""
    ) as file:
        records = list(csv.DictReader(file))

    assert len(records) == 1
    assert records[0]["indicator"] == (
        "http://example.com/malware.exe"
    )
    assert records[0]["category"] == "malware_download"
    assert records[0]["urlhaus_id"] == "1001"


def test_export_empty_urlhaus_records(tmp_path):
    output_file = tmp_path / "empty.json"

    export_urlhaus_json([], output_file)

    with open(output_file, encoding="utf-8") as file:
        records = json.load(file)

    assert records == []
