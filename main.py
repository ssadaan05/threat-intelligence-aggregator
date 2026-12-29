from modules.pipeline import run_pipeline
from modules.report_generator import generate_pdf_report
from modules.ioc_exporter import export_iocs_csv, export_iocs_json
from modules.urlhaus_collector import fetch_urlhaus_feed
from modules.urlhaus_exporter import (
    export_urlhaus_csv,
    export_urlhaus_json,
)
from modules.urlhaus_metadata import generate_urlhaus_metadata


def main():
    """Main entry point of the Threat Intelligence Aggregator."""

    print("=" * 55)
    print("       THREAT INTELLIGENCE AGGREGATOR")
    print("       Python-Based Cybersecurity Project")
    print("=" * 55)

    while True:
        print("\nMAIN MENU")
        print("1. Run Threat Intelligence Pipeline")
        print("2. Generate PDF Report")
        print("3. Export Normalized IOCs (CSV + JSON)")
        print("4. Fetch Live URLhaus Feed")
        print("5. Exit")

        choice = input("Enter your choice (1-5): ").strip()

        if choice == "1":
            try:
                run_pipeline("feeds")
            except (FileNotFoundError, NotADirectoryError, ValueError) as error:
                print(f"\nError: {error}")

        elif choice == "2":
            try:
                records = run_pipeline("feeds")
                generate_pdf_report(records)
            except (FileNotFoundError, NotADirectoryError, ValueError) as error:
                print(f"\nError: {error}")

        elif choice == "3":
            try:
                records = run_pipeline("feeds")

                csv_path = "output/normalized_iocs/normalized_iocs.csv"
                json_path = "output/normalized_iocs/normalized_iocs.json"

                csv_result = export_iocs_csv(records, csv_path)
                json_result = export_iocs_json(records, json_path)

                if csv_result and json_result:
                    print("\nIOC export completed successfully!")
                    print(f"CSV file : {csv_path}")
                    print(f"JSON file: {json_path}")
                else:
                    print("\nIOC export could not be completed.")

            except (FileNotFoundError, NotADirectoryError, ValueError, OSError) as error:
                print(f"\nError: {error}")

        elif choice == "4":
            print("\n=== LIVE URLHAUS THREAT INTELLIGENCE ===")

            try:
                print("\n[1] Fetching URLhaus feed...")

                records = fetch_urlhaus_feed(max_records=1000)
                if records:
                    csv_path = "output/urlhaus/urlhaus_iocs.csv"
                    json_path = "output/urlhaus/urlhaus_iocs.json"

                    export_urlhaus_csv(records, csv_path)
                    export_urlhaus_json(records, json_path)

                    metadata_path = "output/urlhaus/collection_metadata.json"

                    metadata = generate_urlhaus_metadata(
                        records,
                        metadata_path
                    )

                    print(f"Metadata file saved: {metadata_path}")
                    print("Unique indicators:", metadata["unique_indicators"])
                    print("Online URLs:", metadata["url_status"]["online"])
                    print("Offline URLs:", metadata["url_status"]["offline"])

                    print("\n[2] Exporting URLhaus records...")
                    print(f"CSV file saved: {csv_path}")
                    print(f"JSON file saved: {json_path}")

                    print(f"Total URLhaus records downloaded: {len(records)}")

                if records:
                    print("\n[3] Sample IOC records:")

                    for record in records[:5]:
                        print("-" * 60)
                        print("IOC:", record["indicator"])
                        print("Category:", record["category"])
                        print("Status:", record["url_status"])
                        print("URLhaus ID:", record["urlhaus_id"])

                print("\nURLhaus feed collection completed.")

            except Exception as error:
                print(f"\nURLhaus collection failed: {error}")

        elif choice == "5":
            print("Exiting Threat Intelligence Aggregator. Goodbye!")
            break

        else:
            print("\nInvalid choice. Please enter 1, 2, 3, 4, or 5.")


if __name__ == "__main__":
    main()
