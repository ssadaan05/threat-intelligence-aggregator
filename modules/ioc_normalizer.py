from urllib.parse import urlsplit, urlunsplit

from modules.ioc_parser import detect_ioc_type


def _validate_records(records):
    """Validate a collection of IOC records."""

    if not isinstance(records, list):
        raise ValueError("records must be a list.")

    if not all(isinstance(record, dict) for record in records):
        raise ValueError("Each record must be a dictionary.")


def normalize_indicator(value):
    """Normalize an IOC value without changing its meaning."""

    if not isinstance(value, str):
        return None

    indicator = value.strip()

    if not indicator:
        return None

    ioc_type = detect_ioc_type(indicator)

    if ioc_type in {"domain", "email", "hash"}:
        return indicator.lower()

    if ioc_type == "url":
        parsed = urlsplit(indicator)
        hostname = parsed.hostname.lower()

        if parsed.port:
            hostname = f"{hostname}:{parsed.port}"

        if parsed.username or parsed.password:
            return indicator

        return urlunsplit((
            parsed.scheme.lower(),
            hostname,
            parsed.path,
            parsed.query,
            parsed.fragment
        ))

    return indicator


def normalize_record(record):
    """Normalize an IOC record and preserve its metadata."""

    if not isinstance(record, dict):
        raise ValueError("IOC record must be a dictionary.")

    normalized = record.copy()

    indicator = normalize_indicator(record.get("indicator"))

    if indicator is None:
        return None

    normalized["indicator"] = indicator
    normalized["type"] = detect_ioc_type(indicator)

    return normalized


def normalize_records(records):
    """Normalize a collection of IOC records."""

    _validate_records(records)

    normalized_records = []

    for record in records:
        normalized = normalize_record(record)

        if normalized is not None:
            normalized_records.append(normalized)

    return normalized_records


def deduplicate_records(records):
    """
    Remove duplicate indicators while preserving source metadata.

    Uses the highest valid reported confidence as a
    project-defined aggregation heuristic.
    """

    _validate_records(records)

    unique_records = {}

    for record in records:
        indicator = record["indicator"]
        ioc_type = record["type"]
        key = (ioc_type, indicator)

        confidence = record.get("confidence")

        if isinstance(confidence, bool):
            confidence = None
        elif confidence is not None and confidence != "":
            try:
                confidence = int(confidence)
            except (TypeError, ValueError):
                confidence = None

            if confidence is not None and not 0 <= confidence <= 100:
                confidence = None
        else:
            confidence = None

        if key not in unique_records:
            unique_record = record.copy()
            unique_record["sources"] = [
                record.get("source", "unknown")
            ]
            unique_record["confidence"] = confidence
            unique_records[key] = unique_record

        else:
            existing_record = unique_records[key]
            source = record.get("source", "unknown")

            if source not in existing_record["sources"]:
                existing_record["sources"].append(source)

            existing_confidence = existing_record["confidence"]

            if confidence is not None:
                if (
                    existing_confidence is None
                    or confidence > existing_confidence
                ):
                    existing_record["confidence"] = confidence

    return list(unique_records.values())
