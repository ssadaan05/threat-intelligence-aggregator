# Threat Intelligence Aggregator (Non-AI)

## Project Overview

A Python-based cybersecurity toolkit designed to collect, parse, validate, normalize, deduplicate, and correlate Indicators of Compromise (IOCs) from multiple threat intelligence feeds.

The project follows a defensive Blue Team approach and demonstrates how threat intelligence data can be processed and analyzed using Python without Artificial Intelligence or Machine Learning.

## Key Features

- **Multi-Format Feed Collection:** Supports CSV, TXT, and JSON threat intelligence feeds.
- **IOC Detection and Parsing:** Identifies IPv4 addresses, domains, URLs, email addresses, and file hashes.
- **IOC Normalization:** Standardizes indicators for consistent processing.
- **Deduplication:** Removes duplicate indicators while preserving source information.
- **Cross-Feed Correlation:** Tracks indicators appearing across multiple sources.
- **Confidence Aggregation:** Retains the highest valid reported confidence among duplicate records.
- **Risk Scoring:** Calculates illustrative risk scores using confidence, source count, and category.
- **PDF Reporting:** Generates structured PDF reports containing executive summaries, risk distribution, IOC details, and methodology disclaimers.
- **IOC Export:** Exports processed IOC records into CSV and JSON formats, preserving source information and risk assessment details.
- **Automated Testing:** Uses Pytest to validate project functionality.

## Technologies

- Python 3
- Requests
- CSV and JSON
- Regular Expressions
- IP Address Validation
- ReportLab
- Pytest
- Kali Linux

## Project Workflow

1. Collect threat intelligence feeds.
2. Parse and identify IOC types.
3. Normalize indicator values.
4. Remove duplicate indicators.
5. Correlate indicators across sources.
6. Aggregate reported confidence.
7. Calculate illustrative risk scores.
8. Generate PDF threat intelligence reports.
9. Export normalized IOC records into CSV and JSON formats.

## Project Structure

```text
threat-intelligence-aggregator/
├── config/
├── feeds/
│   ├── sample_feed_1.csv
│   ├── sample_feed_2.txt
│   ├── sample_feed_3.json
│   └── README.md
├── modules/
│   ├── feed_collector.py
│   ├── ioc_parser.py
│   ├── ioc_normalizer.py
│   ├── risk_scorer.py
│   ├── ioc_exporter.py
│   ├── report_generator.py
│   └── pipeline.py
├── output/
│   ├── blocklists/
│   ├── normalized_iocs/
│   └── reports/
├── tests/
│   ├── test_feed_collector.py
│   ├── test_ioc_exporter.py
│   ├── test_ioc_normalizer.py
│   ├── test_ioc_parser.py
│   ├── test_report_generator.py
│   └── test_risk_scorer.py
├── screenshots/
├── main.py
├── requirements.txt
└── README.md
```

## Project Screenshots

The following screenshots demonstrate the development, execution, testing, and reporting stages of the project.

### 1. Project Setup

- [Project Structure](screenshots/01_Project_Structure.png)
- [Environment Setup](screenshots/02_Environment_Setup.png)

### 2. Threat Intelligence Feeds

- [CSV Sample Feed](screenshots/03_CSV_Sample_Feed.png)
- [TXT Sample Feed](screenshots/04_TXT_Sample_Feed.png)
- [JSON Sample Feed](screenshots/05_JSON_Sample_Feed.png)
- [Combined Feed Collection](screenshots/06_Combined_Feed_Collection.png)
- [Feed Format Validation](screenshots/07_Feed_Format_Validation.png)

### 3. IOC Processing

- [IOC Parser Integration](screenshots/08_IOC_Parser_Integration.png)
- [Invalid IOC Validation](screenshots/09_Invalid_IOC_Validation.png)
- [IOC Normalization](screenshots/10_IOC_Normalization.png)
- [IOC Deduplication and Correlation](screenshots/11_IOC_Deduplication_Correlation.png)

### 4. Risk Analysis

- [Risk Scoring Tests](screenshots/12_Risk_Scoring_Tests.png)
- [Confidence Aggregation Tests](screenshots/13_Confidence_Aggregation_Tests.png)
- [Integrated Threat Intelligence Pipeline](screenshots/14_Integrated_Threat_Intelligence_Pipeline.png)

### 5. Application and Reporting

- [Main Application Menu](screenshots/15_Main_Application_Menu.png)
- [PDF Report Generation](screenshots/16_PDF_Report_Generation.png)
- [PDF Report Unit Tests](screenshots/17_PDF_Report_Unit_Tests.png)
- [Full Regression Test – 52 Passed](screenshots/18_Full_Regression_Test_52_Passed.png)
- [IOC Export Menu](screenshots/19_IOC_Export_Menu.png)
- [Normalized IOC Export Files](screenshots/20_Normalized_IOC_Export_Files.png)

## How to Run

Clone the repository:

```bash
git clone https://github.com/ssadaan05/threat-intelligence-aggregator.git
cd threat-intelligence-aggregator
```

Create and activate a virtual environment:

```bash
python -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python main.py
```

### Application Menu

1. Run Threat Intelligence Pipeline
2. Generate PDF Report
3. Export Normalized IOCs (CSV + JSON)
4. Exit

### Generated Output

- PDF report: `output/reports/threat_intelligence_report.pdf`
- CSV export: `output/normalized_iocs/normalized_iocs.csv`
- JSON export: `output/normalized_iocs/normalized_iocs.json`

These output files are generated when the corresponding application options are executed.

## Testing

Run the complete test suite:

```bash
python -m pytest -v
```

**Latest verified test result: 52 tests passed.**

## Current Project Status

- Environment and project setup: Completed
- Feed collection: Completed
- IOC parsing: Completed
- IOC normalization and deduplication: Completed
- Cross-feed correlation: Completed
- Confidence aggregation: Completed
- Risk scoring: Completed
- PDF report generation: Completed
- Normalized IOC CSV and JSON export: Completed
- Unit and regression testing: 52 tests passed
- Blocklist generation: Planned

## Important Notes

- Sample feeds contain synthetic test indicators, not confirmed malicious threats.
- Risk scoring is a project-defined prioritization model, not an industry-standard measurement.
- Multiple feed appearances do not independently prove maliciousness.
- Confidence values represent reported source confidence, not confirmed truth.
- Generated IOC exports are intended for analysis and integration.
- Any future blocklist outputs must be reviewed by an analyst before deployment.

## Disclaimer

This project is developed for educational and defensive cybersecurity purposes. Use authorized threat intelligence sources and validate all indicators before taking security actions.
