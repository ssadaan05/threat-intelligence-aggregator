import ipaddress
from pathlib import Path


def generate_blocklists(records, output_directory):
    """Generate separate IP, domain, and URL blocklist files."""


    if not isinstance(records, list):
        raise ValueError("records must be a list.")

    if not all(isinstance(record, dict) for record in records):
        raise ValueError("Each record must be a dictionary.")


    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)

    blocklists = {
        "ip": set(),
        "domain": set(),
        "url": set()
    }

    for record in records:
        raw_indicator = record.get("indicator")
        raw_type = record.get("type")

        if not isinstance(raw_indicator, str):
            continue

        if not isinstance(raw_type, str):
            continue

        indicator = raw_indicator.strip()
        indicator_type = raw_type.lower()

        if not indicator:
            continue

        if indicator_type == "ip":
            try:
                ipaddress.ip_address(indicator)
                blocklists["ip"].add(indicator)
            except ValueError:
                continue

        elif indicator_type == "domain":
            blocklists["domain"].add(indicator.lower())

        elif indicator_type == "url":
            blocklists["url"].add(indicator)

    output_files = {}

    for indicator_type, indicators in blocklists.items():
        output_path = output_directory / f"{indicator_type}_blocklist.txt"

        with open(output_path, "w", encoding="utf-8") as file:
            for indicator in sorted(indicators):
                file.write(indicator + "\n")

        output_files[indicator_type] = {
            "path": str(output_path),
            "count": len(indicators)
        }

    return output_files
