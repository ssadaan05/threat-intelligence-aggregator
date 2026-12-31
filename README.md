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
- **IOC Export:** Exports processed IOC records into CSV and JSON formats.
- **Live URLhaus Integration:** Collects up to 1,000 records from the recent URLhaus feed using the abuse.ch API.
- **URLhaus Data Export:** Exports collected URLhaus indicators into CSV and JSON formats.
- **Collection Metadata:** Generates a JSON metadata file containing collection timestamp, total records, unique indicators, and URL status statistics.
- **Blocklist Generation:** Generates separate IP address, domain, and URL blocklist text files.
- **Duplicate Removal:** Removes duplicate indicators from generated blocklists.
- **Blocklist Validation:** Validates IP addresses before including them in blocklist output.
- **Secure API Key Handling:** Loads the URLhaus Auth-Key from a local `.env` file.
- **Automated Testing:** Uses Pytest to validate project functionality.

## Technologies

- Python 3
- Requests
- Python-dotenv
- CSV and JSON
- Regular Expressions
- IP Address Validation
- ReportLab
- Pytest
- Kali Linux
- URLhaus API (abuse.ch)

## Project Workflow

### Sample Feed Processing

1. Collect sample threat intelligence feeds.
2. Parse and identify IOC types.
3. Normalize indicator values.
4. Remove duplicate indicators.
5. Correlate indicators across sources.
6. Aggregate reported confidence.
7. Calculate illustrative risk scores.
8. Generate PDF threat intelligence reports.
9. Export normalized IOC records into CSV and JSON formats.

### Live URLhaus Processing

1. Load the URLhaus Auth-Key from the local environment file.
2. Fetch up to 1,000 records from the recent URLhaus feed.
3. Extract URL indicators and associated metadata.
4. Export collected records into CSV and JSON formats.
5. Generate collection metadata with UTC timestamp and URL status statistics.

The live URLhaus feed is processed separately from the synthetic sample feeds.

### Blocklist Generation

1. Run the sample IOC processing pipeline.
2. Identify IP addresses, domains, and URLs.
3. Validate IP address syntax before inclusion.
4. Remove duplicate indicators and sort the entries.
5. Generate separate text files for each indicator type.

Generated files are saved in `output/blocklists/`.

## Project Structure

```text
threat-intelligence-aggregator/
│
├── config/
│   └── .gitkeep
│
├── docs/
│   └── .gitkeep
│
├── feeds/
│   ├── README.md
│   ├── sample_feed_1.csv
│   ├── sample_feed_2.txt
│   └── sample_feed_3.json
│
├── modules/
│   ├── __init__.py
│   ├── feed_collector.py
│   ├── ioc_parser.py
│   ├── ioc_normalizer.py
│   ├── pipeline.py
│   ├── risk_scorer.py
│   ├── report_generator.py
│   ├── ioc_exporter.py
│   ├── urlhaus_collector.py
│   ├── urlhaus_exporter.py
│   ├── urlhaus_metadata.py
│   └── blocklist_generator.py
│
├── output/
│   ├── blocklists/
│   │   └── .gitkeep
│   │
│   ├── normalized_iocs/
│   │   └── .gitkeep
│   │
│   ├── reports/
│   │   └── threat_intelligence_report.pdf
│   │
│   └── urlhaus/
│       └── Generated locally (Git ignored)
│
├── screenshots/
│   └── Project screenshots 01–24 (32 image files; uploaded to GitHub)
│
├── tests/
│   ├── __init__.py
│   ├── test_feed_collector.py
│   ├── test_ioc_parser.py
│   ├── test_ioc_normalizer.py
│   ├── test_risk_scorer.py
│   ├── test_report_generator.py
│   ├── test_ioc_exporter.py
│   ├── test_urlhaus_collector.py
│   ├── test_urlhaus_exporter.py
│   ├── test_urlhaus_metadata.py
│   └── test_blocklist_generator.py
│
├── .env                  # Local only; not committed
├── .gitignore
├── main.py
├── README.md
└── requirements.txt
```

**Note:** `.env` and generated URLhaus output files are local-only and must not be committed to GitHub.

## Project Screenshots

The following screenshots demonstrate the development, execution, testing, and reporting stages of the project.

### 1. Project Setup

- [Project Structure](<screenshots/01. Project Structure.png>)
- [Environment Setup](<screenshots/02. Environment Setup.png>)

### 2. Threat Intelligence Feeds

- [CSV Sample Feed](<screenshots/03. CSV Sample Feed.png>)
- [TXT Sample Feed](<screenshots/04. TXT Sample Feed.png>)
- [JSON Sample Feed](<screenshots/05. JSON Sample Feed.png>)
- [Combined Feed Collection](<screenshots/06. Combined Feed Collection.png>)
- [Feed Format Validation](<screenshots/07. Feed Format Validation.png>)

### 3. IOC Processing

- [IOC Parser Integration](<screenshots/08. IOC Parser Integration.png>)
- [Invalid IOC Validation](<screenshots/09. Invalid IOC Validation.png>)
- [IOC Normalization](<screenshots/10. IOC Normalization.png>)
- [IOC Deduplication and Correlation](<screenshots/11. IOC Deduplication Correlation.png>)

### 4. Risk Analysis

- [Risk Scoring Tests](<screenshots/12. Risk Scoring Tests.png>)
- [Confidence Aggregation Tests](<screenshots/13. Confidence_Aggregation Tests.png>)
- [Integrated Threat Intelligence Pipeline (Part 1)](<screenshots/14A. Integrated Threat Intelligence Pipeline.png>)
- [Integrated Threat Intelligence Pipeline (Part 2)](<screenshots/14B. Integrated Threat Intelligence Pipeline.png>)
- [Integrated Threat Intelligence Pipeline (Part 3)](<screenshots/14C. Integrated Threat Intelligence Pipeline.png>)

### 5. Application and Reporting

- [PDF Report Generation (Part 1)](<screenshots/15A. PDF Report Generation.png>)
- [PDF Report Generation (Part 2)](<screenshots/15B. PDF Report Generation.png>)
- [PDF Report Generation (Part 3)](<screenshots/15C. PDF Report Generation.png>)
- [IOC Export Menu (Part 1)](<screenshots/16A. IOC Export Menu.png>)
- [IOC Export Menu (Part 2)](<screenshots/16B. IOC Export Menu.png>)
- [Normalized IOC Export Files](<screenshots/17. Normalized IOC Export Files.png>)

### 6. Live URLhaus Integration

- [URLhaus Live Feed Collection (Part 1)](<screenshots/18A. URLhaus Live Feed Collection.png>)
- [URLhaus Live Feed Collection (Part 2)](<screenshots/18B. URLhaus Live Feed Collection.png>)
- [URLhaus Collection Metadata](<screenshots/19. URLhaus Collection Metadata.png>)
- [URLhaus Export Files](<screenshots/20. URLhaus Export Files.png>)
- [Updated Application Menu](<screenshots/21. Updated Application Menu.png>)

### 7. Blocklist Generation

- [IOC Blocklist Generation (Part 1)](<screenshots/22A. IOC Blocklist Generation.png>)
- [IOC Blocklist Generation (Part 2)](<screenshots/22B. IOC Blocklist Generation.png>)
- [Generated Blocklist Files](<screenshots/23. Generated Blocklist Files.png>)

### 8. Final Regression Testing

- [Full Regression Test – 89 Passed (Part 1)](<screenshots/24A. Full Regression Test 89 Passed.png>)
- [Full Regression Test – 89 Passed (Part 2)](<screenshots/24B. Full Regression Test 89 Passed.png>)

## How to Run

### 1. Clone the Repository

```bash
git clone https://github.com/ssadaan05/threat-intelligence-aggregator.git
cd threat-intelligence-aggregator
```

### 2. Create and Activate a Virtual Environment

```bash
python -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure URLhaus Authentication

Create a local `.env` file in the project root:

```bash
nano .env
```

Add your own URLhaus Auth-Key:

```text
URLHAUS_AUTH_KEY=YOUR_AUTH_KEY
```

Save the file and restrict its permissions:

```bash
chmod 600 .env
```

Never upload `.env` or share your Auth-Key publicly.

### 5. Run the Application

```bash
python main.py
```

## Application Menu

1. Run Threat Intelligence Pipeline
2. Generate PDF Report
3. Export Normalized IOCs (CSV + JSON)
4. Fetch Live URLhaus Feed
5. Generate IOC Blocklists
6. Exit

## Generated Output

### Sample Pipeline

- PDF report: `output/reports/threat_intelligence_report.pdf`
- CSV export: `output/normalized_iocs/normalized_iocs.csv`
- JSON export: `output/normalized_iocs/normalized_iocs.json`

### Live URLhaus Feed

- CSV export: `output/urlhaus/urlhaus_iocs.csv`
- JSON export: `output/urlhaus/urlhaus_iocs.json`
- Collection metadata: `output/urlhaus/collection_metadata.json`

The URLhaus metadata file contains:

- Feed name and source
- Collection timestamp in UTC
- Total records
- Unique indicators
- Online URL count
- Offline URL count
- Other URL status count

Generated URLhaus data is kept locally and excluded from Git commits.

### IOC Blocklists

The application generates three separate blocklist files:

- **IP addresses:** `output/blocklists/ip_blocklist.txt`
- **Domains:** `output/blocklists/domain_blocklist.txt`
- **URLs:** `output/blocklists/url_blocklist.txt`

These files currently contain indicators from synthetic sample feeds. They are for demonstration and testing only, not ready for production deployment.

## Testing

Run the complete test suite:

```bash
python -m pytest -v
```

- **Total automated tests:** 89
- **Latest regression test result:** 89 passed, 0 failed.
- **Blocklist generator tests:** 9 passed.

## Current Project Status

| Component | Status |
|---|---|
| Multi-format feed collection | Completed |
| IOC parsing and detection | Completed |
| IOC normalization | Completed |
| IOC deduplication | Completed |
| Cross-feed correlation | Completed |
| Risk scoring | Completed |
| PDF report generation | Completed |
| Normalized IOC CSV and JSON export | Completed |
| Live URLhaus feed integration | Completed |
| URLhaus collection metadata | Completed |
| IOC blocklist generation | Completed |
| Automated testing | 89 tests passed |

## Important Notes

- Sample feeds contain synthetic test indicators, not confirmed malicious threats.
- URLhaus provides real threat intelligence data; its indicators should still be independently validated.
- Confidence values represent reported source confidence, not confirmed truth.
- Risk scoring is a project-defined prioritization model, not an industry-standard measurement.
- Multiple feed appearances do not independently prove maliciousness.
- The live URLhaus feed is kept separate from the synthetic sample pipeline.
- Generated blocklists currently use synthetic sample indicators and are intended for demonstration and testing only.
- IP addresses are validated before being included in blocklists.
- Generated blocklists must be reviewed by a security analyst before any deployment.
- URLhaus indicators are untrusted threat-intelligence data. The project collects and stores them but does not visit or execute the listed URLs.

## Disclaimer

This project is developed for educational and defensive cybersecurity purposes. Use authorized threat intelligence sources and validate all indicators before taking security actions.
