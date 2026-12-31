from unittest.mock import patch, Mock

import pytest
import requests

from modules.urlhaus_collector import fetch_urlhaus_feed


SAMPLE_CSV = """################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1001","2026-12-28 16:55:26","http://example.com/malware.exe","online","","malware_download","exe","https://urlhaus.abuse.ch/url/1001/","test"
"1002","2026-12-28 16:50:00","http://example.org/bad.sh","offline","","malware_download","sh","https://urlhaus.abuse.ch/url/1002/","test"
"""


def mock_response(csv_data=SAMPLE_CSV, status_code=200):
    response = Mock()
    response.status_code = status_code
    response.encoding = "utf-8"
    response.iter_lines.return_value = iter(csv_data.splitlines())
    response.raise_for_status.return_value = None
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=None)
    return response


@patch("modules.urlhaus_collector.load_dotenv")
@patch("modules.urlhaus_collector.requests.get")
def test_fetch_urlhaus_feed(mock_get, mock_load_dotenv, monkeypatch):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")
    mock_get.return_value = mock_response()

    records = fetch_urlhaus_feed()

    assert len(records) == 2
    assert records[0]["indicator"] == "http://example.com/malware.exe"
    assert records[0]["category"] == "malware_download"
    assert records[0]["source"] == "URLhaus"
    assert records[0]["urlhaus_id"] == "1001"


@patch("modules.urlhaus_collector.load_dotenv")
@patch("modules.urlhaus_collector.requests.get")
def test_fetch_urlhaus_feed_respects_limit(
    mock_get, mock_load_dotenv, monkeypatch
):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    csv_data = SAMPLE_CSV + (
        '"1003","2026-12-28 16:40:00",'
        '"http://example.net/test.exe","online","",'
        '"malware_download","exe",'
        '"https://urlhaus.abuse.ch/url/1003/","test"\n'
    )

    mock_get.return_value = mock_response(csv_data)

    records = fetch_urlhaus_feed(max_records=1)

    assert len(records) == 1


@patch("modules.urlhaus_collector.load_dotenv")
def test_fetch_urlhaus_feed_missing_auth_key(
    mock_load_dotenv, monkeypatch
):
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)

    with pytest.raises(ValueError, match="URLHAUS_AUTH_KEY"):
        fetch_urlhaus_feed()


@patch("modules.urlhaus_collector.load_dotenv")
@patch("modules.urlhaus_collector.requests.get")
def test_fetch_urlhaus_feed_http_error(
    mock_get, mock_load_dotenv, monkeypatch
):
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-key")

    response = mock_response()
    response.raise_for_status.side_effect = (
        requests.exceptions.HTTPError("HTTP error")
    )
    mock_get.return_value = response

    with pytest.raises(requests.exceptions.HTTPError, match="HTTP error"):
        fetch_urlhaus_feed()


@pytest.mark.parametrize("invalid_limit", [0, -1, 1.5, "100", True])
def test_fetch_urlhaus_feed_invalid_limit(invalid_limit):
    with pytest.raises(ValueError, match="max_records"):
        fetch_urlhaus_feed(max_records=invalid_limit)
