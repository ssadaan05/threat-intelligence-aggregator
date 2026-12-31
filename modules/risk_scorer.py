def calculate_risk_score(record):
    """
    Calculate an illustrative IOC risk score.

    This is a project-defined prioritization model,
    not a universal threat intelligence standard.
    """

    if not isinstance(record, dict):
        raise ValueError("IOC record must be a dictionary.")

    confidence = record.get("confidence")
    sources = record.get("sources", [])
    category = record.get("category", "unknown")

    # Validate confidence
    if confidence is None or confidence == "":
        confidence = 0

    try:
        confidence = int(confidence)
    except (TypeError, ValueError):
        raise ValueError("Confidence must be a number between 0 and 100.")

    if not 0 <= confidence <= 100:
        raise ValueError("Confidence must be between 0 and 100.")

    # Validate source information
    if not isinstance(sources, list):
        raise ValueError("Sources must be provided as a list.")

    source_count = len(set(sources))

    # Confidence contributes up to 60 points
    confidence_points = round(confidence * 0.60)

    # Multiple sources contribute up to 30 points
    source_points = min(source_count * 10, 30)

    # Category contributes up to 10 points
    category_points = 10 if category == "malicious" else 0

    total_score = min(
        confidence_points + source_points + category_points,
        100
    )

    # Assign a project-defined risk level
    if total_score >= 75:
        risk_level = "High"
    elif total_score >= 40:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": total_score,
        "risk_level": risk_level,
        "confidence_points": confidence_points,
        "source_points": source_points,
        "category_points": category_points
    }


def score_records(records):
    """Calculate risk scores for a collection of IOC records."""

    if not isinstance(records, list):
        raise ValueError("records must be a list.")

    if not all(isinstance(record, dict) for record in records):
        raise ValueError("Each record must be a dictionary.")

    scored_records = []

    for record in records:
        scored_record = record.copy()
        scored_record.update(calculate_risk_score(record))
        scored_records.append(scored_record)

    return scored_records
