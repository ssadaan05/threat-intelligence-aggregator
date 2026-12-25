# Sample Threat Intelligence Feeds

This directory contains synthetic datasets for development
and testing of the Threat Intelligence Aggregator.

## Available Feeds

1. sample_feed_1.csv - CSV format
2. sample_feed_2.txt - Plain-text format
3. sample_feed_3.json - JSON format

## Data Classification

All indicators are synthetic testing examples.

- IP addresses use documentation-only address ranges.
- Domains use the reserved .test namespace.
- URLs use fictional .test domains.
- Hashes are format-valid test values.
- Email addresses use fictional example domains.

These feeds do not represent confirmed malicious indicators.

## Purpose

- Test feed ingestion.
- Test IOC parsing.
- Test validation.
- Test normalization.
- Test cross-feed correlation.

Do not deploy these sample indicators as production blocklists.
