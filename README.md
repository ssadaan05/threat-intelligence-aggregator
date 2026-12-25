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
│   ├── report_generator.py
│   └── pipeline.py
├── output/
│   ├── blocklists/
│   ├── normalized_iocs/
│   └── reports/
├── tests/
├── screenshots/
├── main.py
├── requirements.txt
└── README.md
```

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
3. Exit

## Testing

Run the complete test suite:

```bash
python -m pytest -v
```

**Latest verified test result:** 48 tests passed.

## Current Project Status

- Environment and project setup: Completed
- Feed collection: Completed
- IOC parsing: Completed
- IOC normalization and deduplication: Completed
- Cross-feed correlation: Completed
- Confidence aggregation: Completed
- Risk scoring: Completed
- PDF report generation: Completed
- Unit and regression testing: 48 tests passed

## Important Notes

- Sample feeds contain synthetic test indicators, not confirmed malicious threats.
- Risk scoring is a project-defined prioritization model, not an industry-standard measurement.
- Multiple feed appearances do not independently prove maliciousness.
- Confidence values represent reported source confidence, not confirmed truth.
- Blocklist outputs require analyst review before deployment.

## Disclaimer

This project is developed for educational and defensive cybersecurity purposes. Use authorized threat intelligence sources and validate all indicators before taking security actions.
