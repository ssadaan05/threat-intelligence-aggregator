import json
from datetime import datetime

from modules.urlhaus_metadata import generate_urlhaus_metadata


SAMPLE_RECORDS = [
    {
        "indicator": "http://example.com/file.exe",
        "url_status": "online"
    },
    {
        "indicator": "http://example.org/bad.sh",
        "url_status": "offline"
    },
    {
        "indicator": "http://example.net/test.exe",
        "url_status": "online"
    }
]


def test_generate_urlhaus_metadata(tmp_path):
    output_file = tmp_path / "urlhaus" / "metadata.json"

    metadata = generate_urlhaus_metadata(
        SAMPLE_RECORDS,
        output_file
    )

    assert output_file.exists()
    assert metadata["feed_name"] == "URLhaus"
    assert metadata["source"] == "abuse.ch"
    assert metadata["total_records"] == 3
    assert metadata["unique_indicators"] == 3
    assert metadata["url_status"]["online"] == 2
    assert metadata["url_status"]["offline"] == 1
    assert metadata["url_status"]["other"] == 0


def test_metadata_timestamp_is_utc(tmp_path):
    output_file = tmp_path / "metadata.json"

    metadata = generate_urlhaus_metadata(
        SAMPLE_RECORDS,
        output_file
    )

    timestamp = datetime.fromisoformat(
        metadata["collection_timestamp_utc"]
    )

    assert timestamp.tzinfo is not None
    assert timestamp.utcoffset().total_seconds() == 0


def test_generate_metadata_with_empty_records(tmp_path):
    output_file = tmp_path / "metadata.json"

    metadata = generate_urlhaus_metadata(
        [],
        output_file
    )

    assert metadata["total_records"] == 0
    assert metadata["unique_indicators"] == 0
    assert metadata["url_status"]["online"] == 0
    assert metadata["url_status"]["offline"] == 0
    assert metadata["url_status"]["other"] == 0

    with open(output_file, encoding="utf-8") as file:
        saved_metadata = json.load(file)

    assert saved_metadata == metadata


def test_metadata_handles_missing_and_invalid_status(tmp_path):
    records = [
        {"indicator": "http://example.com/a", "url_status": None},
        {"indicator": "http://example.org/b", "url_status": 123},
        {"indicator": "http://example.net/c"},
        {"indicator": "http://example.edu/d", "url_status": "online"},
    ]

    metadata = generate_urlhaus_metadata(
        records,
        tmp_path / "metadata.json",
    )

    assert metadata["total_records"] == 4
    assert metadata["url_status"]["online"] == 1
    assert metadata["url_status"]["offline"] == 0
    assert metadata["url_status"]["other"] == 3
