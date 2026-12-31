import csv
import json
from pathlib import Path


def _validate_records(records):
    """Validate URLhaus export input."""

    if not isinstance(records, list):
        raise ValueError("records must be a list.")

    if not all(isinstance(record, dict) for record in records):
        raise ValueError("Each record must be a dictionary.")


def export_urlhaus_json(records, output_path):
    """Export URLhaus IOC records to JSON."""

    _validate_records(records)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)

    return output_path


def export_urlhaus_csv(records, output_path):
    """Export URLhaus IOC records to CSV."""

    _validate_records(records)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "indicator",
        "type",
        "source",
        "category",
        "confidence",
        "collected_at",
        "url_status",
        "tags",
        "urlhaus_id",
        "last_online",
        "reporter",
        "urlhaus_link"
    ]

    with open(
        output_path,
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
            extrasaction="ignore"
        )

        writer.writeheader()
        writer.writerows(records)

    return output_path
