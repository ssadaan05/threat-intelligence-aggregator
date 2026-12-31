import pytest

from modules.ioc_normalizer import (
    normalize_indicator,
    normalize_record,
    normalize_records,
    deduplicate_records,
)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("  PORTAL.EXAMPLE.TEST  ", "portal.example.test"),
        ("ANALYST@SAMPLE.EXAMPLE.TEST", "analyst@sample.example.test"),
        (
            "HTTPS://DOWNLOAD.EXAMPLE.TEST/File",
            "https://download.example.test/File",
        ),
        (
            "D41D8CD98F00B204E9800998ECF8427E",
            "d41d8cd98f00b204e9800998ecf8427e",
        ),
        ("192.0.2.10", "192.0.2.10"),
        ("   ", None),
        ("", None),
    ],
)
def test_normalize_indicator(value, expected):
    assert normalize_indicator(value) == expected


def test_normalize_record_preserves_metadata():
    record = {
        "indicator": "PORTAL.EXAMPLE.TEST",
        "type": "unknown",
        "source": "Feed-A",
        "confidence": 60,
    }

    result = normalize_record(record)

    assert result["indicator"] == "portal.example.test"
    assert result["type"] == "domain"
    assert result["source"] == "Feed-A"
    assert result["confidence"] == 60


def test_normalize_record_rejects_invalid_record():
    with pytest.raises(ValueError):
        normalize_record("not a dictionary")


def test_normalize_record_skips_empty_indicator():
    record = {
        "indicator": "   ",
        "type": "unknown",
        "source": "Feed-A",
    }

    assert normalize_record(record) is None


def test_normalize_records():
    records = [
        {"indicator": "PORTAL.EXAMPLE.TEST", "source": "Feed-A"},
        {"indicator": "192.0.2.10", "source": "Feed-B"},
    ]

    results = normalize_records(records)

    assert len(results) == 2
    assert results[0]["type"] == "domain"
    assert results[1]["type"] == "ip"


def test_deduplicate_records_preserves_sources():
    records = [
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-A",
        },
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-B",
        },
    ]

    results = deduplicate_records(records)

    assert len(results) == 1
    assert results[0]["sources"] == ["Feed-A", "Feed-B"]


def test_deduplicate_records_keeps_different_indicators():
    records = [
        {"indicator": "portal.example.test", "type": "domain"},
        {"indicator": "192.0.2.10", "type": "ip"},
    ]

    results = deduplicate_records(records)

    assert len(results) == 2
def test_deduplicate_records_keeps_highest_confidence():
    records = [
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-A",
            "confidence": 60,
        },
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-B",
            "confidence": 85,
        },
    ]

    result = deduplicate_records(records)

    assert len(result) == 1
    assert result[0]["confidence"] == 85


def test_deduplicate_records_ignores_missing_confidence():
    records = [
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-A",
            "confidence": 70,
        },
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-B",
            "confidence": None,
        },
    ]

    result = deduplicate_records(records)

    assert result[0]["confidence"] == 70


def test_deduplicate_records_confidence_is_order_independent():
    records = [
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-A",
            "confidence": 40,
        },
        {
            "indicator": "portal.example.test",
            "type": "domain",
            "source": "Feed-B",
            "confidence": 90,
        },
    ]

    forward = deduplicate_records(records)
    reverse = deduplicate_records(list(reversed(records)))

    assert forward[0]["confidence"] == 90
    assert reverse[0]["confidence"] == 90


def test_normalize_records_rejects_invalid_input():
    with pytest.raises(ValueError, match="records must be a list"):
        normalize_records("invalid")


def test_deduplicate_records_rejects_invalid_input():
    with pytest.raises(ValueError, match="records must be a list"):
        deduplicate_records("invalid")


def test_deduplicate_records_rejects_invalid_record_type():
    records = [
        {"indicator": "portal.example.test", "type": "domain"},
        "invalid record",
    ]

    with pytest.raises(ValueError, match="Each record must be a dictionary"):
        deduplicate_records(records)
