from modules.pipeline import run_pipeline
from modules.report_generator import generate_pdf_report
from modules.ioc_exporter import export_iocs_csv, export_iocs_json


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
        print("4. Exit")

        choice = input("\nEnter your choice (1-4): ").strip()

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
            print("\nExiting Threat Intelligence Aggregator.")
            break

        else:
            print("\nInvalid choice. Please enter 1, 2, 3, or 4.")


if __name__ == "__main__":
    main()
