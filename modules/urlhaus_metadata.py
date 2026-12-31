import json
from datetime import datetime, timezone
from pathlib import Path


def generate_urlhaus_metadata(records, output_path):
    """Generate metadata for a URLhaus feed collection."""

    total_records = len(records)

    unique_indicators = len({
        record.get("indicator")
        for record in records
        if record.get("indicator")
    })

    online_count = sum(
        1 for record in records
        if isinstance(record.get("url_status"), str)
        and record["url_status"].lower() == "online"
    )

    offline_count = sum(
        1 for record in records
        if isinstance(record.get("url_status"), str)
        and record["url_status"].lower() == "offline"
    )

    metadata = {
        "feed_name": "URLhaus",
        "source": "abuse.ch",
        "collection_timestamp_utc": (
            datetime.now(timezone.utc).isoformat()
        ),
        "total_records": total_records,
        "unique_indicators": unique_indicators,
        "url_status": {
            "online": online_count,
            "offline": offline_count,
            "other": total_records - online_count - offline_count
        }
    }

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(metadata, file, indent=4)

    return metadata
