import csv
import json
import os


def export_iocs_csv(records, output_path):
    """Export normalized IOC records to a CSV file."""

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    if not records:
        return False

    fieldnames = [
        "indicator",
        "type",
        "sources",
        "confidence",
        "risk_score",
        "risk_level",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for record in records:
            row = record.copy()
            row["sources"] = ", ".join(row.get("sources", []))
            writer.writerow({
                field: row.get(field, "")
                for field in fieldnames
            })

    return True

def export_iocs_json(records, output_path):
    """Export normalized IOC records to a JSON file."""

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)

    return True
