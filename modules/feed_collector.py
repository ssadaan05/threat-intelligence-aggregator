import csv
import json
from pathlib import Path


def read_csv_feed(file_path):
    """Read IOC records from a CSV feed."""

    records = []

    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required_columns = {"indicator"}

        if not reader.fieldnames or not required_columns.issubset(
            {column.strip().lower() for column in reader.fieldnames}
        ):
            raise ValueError("CSV feed must contain an indicator column.")

        for row in reader:
            normalized_row = {
                key.strip().lower(): value.strip() if value else ""
                for key, value in row.items()
                if key is not None
            }

            indicator = normalized_row.get("indicator", "")

            if not indicator:
                continue

            records.append({
                "indicator": indicator,
                "type": normalized_row.get("type") or "unknown",
                "source": normalized_row.get("source") or Path(file_path).name,
                "category": normalized_row.get("category") or "unknown",
                "confidence": normalized_row.get("confidence") or None,
                "collected_at": normalized_row.get("collected_at") or None
            })

    return records


def read_txt_feed(file_path):
    """Read plain-text IOC indicators, one per line."""

    records = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            indicator = line.strip()

            if not indicator or indicator.startswith("#"):
                continue

            records.append({
                "indicator": indicator,
                "type": "unknown",
                "source": Path(file_path).name,
                "category": "unknown",
                "confidence": None,
                "collected_at": None
            })

    return records


def read_json_feed(file_path):
    """Read IOC records from a JSON feed."""

    records = []

    with open(file_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("JSON feed must contain an object.")

    indicators = data.get("indicators")

    if not isinstance(indicators, list):
        raise ValueError("JSON feed must contain an indicators list.")

    feed_name = data.get("feed_name") or Path(file_path).name

    for item in indicators:
        if not isinstance(item, dict):
            continue

        indicator = item.get("indicator")

        if not isinstance(indicator, str) or not indicator.strip():
            continue

        records.append({
            "indicator": indicator.strip(),
            "type": item.get("type") or "unknown",
            "source": feed_name,
            "category": item.get("category") or "unknown",
            "confidence": item.get("confidence"),
            "collected_at": item.get("collected_at")
        })

    return records


def load_feed(file_path):
    """Automatically detect and load a supported feed format."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Feed file not found: {path}")

    extension = path.suffix.lower()

    if extension == ".csv":
        return read_csv_feed(path)

    elif extension == ".txt":
        return read_txt_feed(path)

    elif extension == ".json":
        return read_json_feed(path)

    else:
        raise ValueError(f"Unsupported feed format: {extension}")


def load_feeds(directory):
    """Load all supported feed files from a directory."""

    feed_directory = Path(directory)

    if not feed_directory.is_dir():
        raise NotADirectoryError(
            f"Feed directory not found: {feed_directory}"
        )

    supported_extensions = {".csv", ".txt", ".json"}

    all_records = []

    for file_path in sorted(feed_directory.iterdir()):
        if file_path.is_file() and file_path.suffix.lower() in supported_extensions:
            records = load_feed(file_path)
            all_records.extend(records)

    return all_records
