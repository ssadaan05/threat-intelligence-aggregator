from modules.feed_collector import load_feeds
from modules.ioc_parser import parse_ioc
from modules.ioc_normalizer import normalize_records, deduplicate_records
from modules.risk_scorer import score_records


def run_pipeline(feed_directory="feeds"):
    """Run the complete threat intelligence processing pipeline."""

    print("\n=== THREAT INTELLIGENCE AGGREGATOR ===")

    print("\n[1] Collecting feed records...")
    records = load_feeds(feed_directory)
    print(f"Total collected records: {len(records)}")

    print("\n[2] Parsing indicators...")
    parsed_records = []

    for record in records:
        parsed = parse_ioc(record.get("indicator", ""))

        updated_record = record.copy()
        updated_record.update(parsed)

        parsed_records.append(updated_record)

    print(f"Total parsed records: {len(parsed_records)}")

    print("\n[3] Normalizing indicators...")
    normalized_records = normalize_records(parsed_records)
    print(f"Total normalized records: {len(normalized_records)}")

    print("\n[4] Removing duplicate indicators...")
    unique_records = deduplicate_records(normalized_records)
    print(f"Unique indicators: {len(unique_records)}")

    print("\n[5] Calculating IOC risk scores...")
    scored_records = score_records(unique_records)
    print(f"Total scored indicators: {len(scored_records)}")

    print("\n=== PIPELINE RESULTS ===")

    for index, record in enumerate(scored_records, start=1):
        print(f"\n{index}. Indicator : {record['indicator']}")
        print(f"   Type        : {record['type']}")
        print(f"   Sources     : {', '.join(record['sources'])}")
        print(f"   Confidence  : {record.get('confidence')}")
        print(f"   Risk Score  : {record['risk_score']}/100")
        print(f"   Risk Level  : {record['risk_level']}")

    print("\n=== PIPELINE COMPLETED ===")

    return scored_records


if __name__ == "__main__":
    run_pipeline()
