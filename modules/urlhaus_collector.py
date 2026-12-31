import csv
import os

import requests
from dotenv import load_dotenv


URLHAUS_EXPORT_URL = (
    "https://urlhaus-api.abuse.ch/v2/files/exports/{}/recent.csv"
)


def fetch_urlhaus_feed(max_records=1000):
    """Stream and parse the recent URLhaus CSV feed."""

    if (
        isinstance(max_records, bool)
        or not isinstance(max_records, int)
        or max_records <= 0
    ):
        raise ValueError("max_records must be a positive integer.")

    load_dotenv()

    auth_key = os.getenv("URLHAUS_AUTH_KEY")

    if not auth_key:
        raise ValueError("URLHAUS_AUTH_KEY not found in .env file.")

    url = URLHAUS_EXPORT_URL.format(auth_key)

    records = []

    with requests.get(
        url,
        stream=True,
        timeout=(10, 60)
    ) as response:

        response.raise_for_status()
        response.encoding = "utf-8"

        # Skip comments but preserve the CSV header.
        def csv_lines():
            for line in response.iter_lines(
                chunk_size=64 * 1024,
                decode_unicode=True
            ):
                if not line:
                    continue

                if line.startswith("#"):
                    if "id,dateadded,url," in line:
                        yield line.lstrip("# ").strip()
                    continue

                yield line

        reader = csv.DictReader(csv_lines())

        for row in reader:
            indicator = (row.get("url") or "").strip()

            if not indicator:
                continue

            records.append({
                "indicator": indicator,
                "type": "url",
                "source": "URLhaus",
                "category": (row.get("threat") or "unknown").strip(),
                "confidence": None,
                "collected_at": (
                    (row.get("dateadded") or "").strip() or None
                ),
                "url_status": (
                    (row.get("url_status") or "").strip()
                ),
                "tags": (row.get("tags") or "").strip(),
                "urlhaus_id": (row.get("id") or "").strip(),
                "last_online": (
                    (row.get("last_online") or "").strip() or None
                ),
                "reporter": (row.get("reporter") or "").strip(),
                "urlhaus_link": (
                    (row.get("urlhaus_link") or "").strip()
                )
            })

            if len(records) >= max_records:
                break

    return records
