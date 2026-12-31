from pathlib import Path

import pytest

from modules.blocklist_generator import generate_blocklists


def test_generate_ip_blocklist(tmp_path):
    records = [
        {"indicator": "192.0.2.10", "type": "ip"},
        {"indicator": "198.51.100.20", "type": "ip"},
    ]

    result = generate_blocklists(records, tmp_path)

    ip_file = Path(result["ip"]["path"])

    assert result["ip"]["count"] == 2
    assert ip_file.read_text().splitlines() == [
        "192.0.2.10",
        "198.51.100.20",
    ]


def test_generate_domain_blocklist(tmp_path):
    records = [
        {"indicator": "EXAMPLE.COM", "type": "domain"},
        {"indicator": "test.example", "type": "domain"},
    ]

    result = generate_blocklists(records, tmp_path)

    domain_file = Path(result["domain"]["path"])

    assert result["domain"]["count"] == 2
    assert domain_file.read_text().splitlines() == [
        "example.com",
        "test.example",
    ]


def test_generate_url_blocklist(tmp_path):
    records = [
        {"indicator": "https://example.com/path", "type": "url"},
        {"indicator": "http://test.example/file", "type": "url"},
    ]

    result = generate_blocklists(records, tmp_path)

    url_file = Path(result["url"]["path"])

    assert result["url"]["count"] == 2
    assert len(url_file.read_text().splitlines()) == 2


def test_remove_duplicate_indicators(tmp_path):
    records = [
        {"indicator": "192.0.2.10", "type": "ip"},
        {"indicator": "192.0.2.10", "type": "ip"},
        {"indicator": "EXAMPLE.COM", "type": "domain"},
        {"indicator": "example.com", "type": "domain"},
    ]

    result = generate_blocklists(records, tmp_path)

    assert result["ip"]["count"] == 1
    assert result["domain"]["count"] == 1


def test_reject_invalid_ip(tmp_path):
    records = [
        {"indicator": "999.999.999.999", "type": "ip"},
        {"indicator": "192.0.2.10", "type": "ip"},
    ]

    result = generate_blocklists(records, tmp_path)

    assert result["ip"]["count"] == 1
    assert Path(result["ip"]["path"]).read_text().splitlines() == [
        "192.0.2.10"
    ]


def test_empty_records(tmp_path):
    result = generate_blocklists([], tmp_path)

    assert result["ip"]["count"] == 0
    assert result["domain"]["count"] == 0
    assert result["url"]["count"] == 0

    assert (tmp_path / "ip_blocklist.txt").exists()
    assert (tmp_path / "domain_blocklist.txt").exists()
    assert (tmp_path / "url_blocklist.txt").exists()


def test_reject_invalid_records_input(tmp_path):
    with pytest.raises(ValueError, match="records must be a list"):
        generate_blocklists("invalid", tmp_path)


def test_reject_invalid_record_type(tmp_path):
    records = [
        {"indicator": "192.0.2.10", "type": "ip"},
        "invalid record",
    ]

    with pytest.raises(ValueError, match="Each record must be a dictionary"):
        generate_blocklists(records, tmp_path)


def test_ignore_non_string_indicators(tmp_path):
    records = [
        {"indicator": 12345, "type": "ip"},
        {"indicator": None, "type": "domain"},
        {"indicator": "example.com", "type": "domain"},
    ]

    result = generate_blocklists(records, tmp_path)

    assert result["ip"]["count"] == 0
    assert result["domain"]["count"] == 1
