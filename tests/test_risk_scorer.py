import pytest

from modules.risk_scorer import (
    calculate_risk_score,
    score_records,
)


def test_low_risk_score():
    record = {
        "confidence": 20,
        "sources": ["Feed-A"],
        "category": "test",
    }

    result = calculate_risk_score(record)

    assert result["risk_score"] == 22
    assert result["risk_level"] == "Low"


def test_medium_risk_score():
    record = {
        "confidence": 60,
        "sources": ["Feed-A", "Feed-B"],
        "category": "test",
    }

    result = calculate_risk_score(record)

    assert result["risk_score"] == 56
    assert result["risk_level"] == "Medium"


def test_high_risk_score():
    record = {
        "confidence": 100,
        "sources": ["Feed-A", "Feed-B", "Feed-C"],
        "category": "malicious",
    }

    result = calculate_risk_score(record)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "High"


@pytest.mark.parametrize("confidence", [-1, 101, "invalid"])
def test_invalid_confidence(confidence):
    record = {
        "confidence": confidence,
        "sources": [],
        "category": "test",
    }

    with pytest.raises(ValueError):
        calculate_risk_score(record)


def test_missing_confidence_defaults_to_zero():
    record = {
        "sources": [],
        "category": "test",
    }

    result = calculate_risk_score(record)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low"


def test_source_points_are_limited_to_30():
    record = {
        "confidence": 0,
        "sources": ["A", "B", "C", "D"],
        "category": "test",
    }

    result = calculate_risk_score(record)

    assert result["source_points"] == 30
    assert result["risk_score"] == 30


def test_duplicate_sources_are_not_counted_twice():
    record = {
        "confidence": 0,
        "sources": ["Feed-A", "Feed-A"],
        "category": "test",
    }

    result = calculate_risk_score(record)

    assert result["source_points"] == 10


def test_score_records():
    records = [
        {
            "indicator": "192.0.2.10",
            "confidence": 20,
            "sources": ["Feed-A"],
            "category": "test",
        }
    ]

    results = score_records(records)

    assert len(results) == 1
    assert results[0]["risk_score"] == 22
    assert results[0]["risk_level"] == "Low"
