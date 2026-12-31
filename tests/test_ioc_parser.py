import pytest

from modules.ioc_parser import (
    detect_ioc_type,
    parse_ioc,
    parse_iocs,
)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("192.0.2.10", "ip"),
        ("portal.example.test", "domain"),
        ("https://download.example.test/file", "url"),
        ("analyst@sample.example.test", "email"),
        ("d41d8cd98f00b204e9800998ecf8427e", "hash"),
        ("999.999.999.999", "unknown"),
        ("invalid_domain", "unknown"),
        ("", "unknown"),
        ("   ", "unknown"),
    ],
)
def test_detect_ioc_type(value, expected):
    assert detect_ioc_type(value) == expected


def test_parse_ioc():
    result = parse_ioc("  portal.example.test  ")

    assert result == {
        "indicator": "portal.example.test",
        "type": "domain",
    }


def test_parse_iocs():
    values = [
        "192.0.2.10",
        "portal.example.test",
        "invalid_domain",
    ]

    results = parse_iocs(values)

    assert len(results) == 3
    assert results[0]["type"] == "ip"
    assert results[1]["type"] == "domain"
    assert results[2]["type"] == "unknown"


def test_parse_iocs_rejects_invalid_input():
    with pytest.raises(ValueError, match="values must be a list"):
        parse_iocs("192.0.2.10")


def test_parse_iocs_rejects_non_list_input():
    with pytest.raises(ValueError, match="values must be a list"):
        parse_iocs(None)
