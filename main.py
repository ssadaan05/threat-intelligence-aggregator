from modules.pipeline import run_pipeline
from modules.report_generator import generate_pdf_report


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
        print("3. Exit")

        choice = input("\nEnter your choice (1-3): ").strip()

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
            print("\nExiting Threat Intelligence Aggregator.")
            break

        else:
            print("\nInvalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
