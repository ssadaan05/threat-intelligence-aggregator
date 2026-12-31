import pytest

from modules.feed_collector import (
    read_csv_feed,
    read_txt_feed,
    read_json_feed,
    load_feed,
    load_feeds,
)


FEEDS_DIR = "feeds"


def test_read_csv_feed():
    records = read_csv_feed(
        f"{FEEDS_DIR}/sample_feed_1.csv"
    )

    assert len(records) == 4
    assert records[0]["indicator"] == "192.0.2.10"
    assert records[0]["type"] == "ip"


def test_read_txt_feed():
    records = read_txt_feed(
        f"{FEEDS_DIR}/sample_feed_2.txt"
    )

    assert len(records) == 4
    assert records[0]["indicator"] == "198.51.100.20"
    assert records[0]["type"] == "unknown"


def test_read_json_feed():
    records = read_json_feed(
        f"{FEEDS_DIR}/sample_feed_3.json"
    )

    assert len(records) == 4
    assert records[0]["indicator"] == "192.0.2.10"
    assert records[0]["type"] == "ip"


def test_load_feed_csv():
    records = load_feed(
        f"{FEEDS_DIR}/sample_feed_1.csv"
    )

    assert len(records) == 4


def test_load_feed_txt():
    records = load_feed(
        f"{FEEDS_DIR}/sample_feed_2.txt"
    )

    assert len(records) == 4


def test_load_feed_json():
    records = load_feed(
        f"{FEEDS_DIR}/sample_feed_3.json"
    )

    assert len(records) == 4


def test_load_all_feeds():
    records = load_feeds(FEEDS_DIR)

    assert len(records) == 12


def test_missing_feed():
    with pytest.raises(FileNotFoundError):
        load_feed("feeds/missing_feed.csv")


def test_unsupported_feed_format(tmp_path):
    unsupported_file = tmp_path / "sample.xml"
    unsupported_file.write_text("<feed></feed>")

    with pytest.raises(ValueError, match="Unsupported feed format"):
        load_feed(str(unsupported_file))


def test_load_feeds_rejects_none_input():
    with pytest.raises(TypeError):
        load_feeds(None)


def test_load_feeds_rejects_file_instead_of_directory(tmp_path):
    file_path = tmp_path / "not_a_directory.txt"
    file_path.write_text("192.0.2.10")

    with pytest.raises(NotADirectoryError):
        load_feeds(file_path)
