import ipaddress
import re
from urllib.parse import urlparse


# Regular expressions for IOC detection
EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
)

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)

HASH_PATTERNS = {
    32: "md5",
    40: "sha1",
    64: "sha256"
}


def is_ipv4(value):
    """Check whether a value is a valid IPv4 address."""
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_url(value):
    """Check whether a value is an HTTP or HTTPS URL."""
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme.lower() in {"http", "https"}
            and bool(parsed.netloc)
            and bool(parsed.hostname)
            and not any(char.isspace() for char in value)
        )
    except ValueError:
        return False


def is_email(value):
    """Check whether a value has a basic email address format."""
    return bool(EMAIL_PATTERN.fullmatch(value))


def is_domain(value):
    """Check whether a value has a basic domain name format."""
    if not DOMAIN_PATTERN.fullmatch(value):
        return False

    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        return True


def detect_hash(value):
    """Identify MD5, SHA-1 or SHA-256 hash formats."""
    if not re.fullmatch(r"[A-Fa-f0-9]+", value):
        return None

    return HASH_PATTERNS.get(len(value))


def detect_ioc_type(value):
    """Identify the type of a single indicator."""

    if not isinstance(value, str):
        return "unknown"

    value = value.strip()

    if not value:
        return "unknown"

    if is_url(value):
        return "url"

    if is_ipv4(value):
        return "ip"

    if is_email(value):
        return "email"

    hash_type = detect_hash(value)

    if hash_type:
        return "hash"

    if is_domain(value):
        return "domain"

    return "unknown"


def parse_ioc(value):
    """Return a normalized indicator and its detected type."""

    if not isinstance(value, str):
        return {
            "indicator": value,
            "type": "unknown"
        }

    indicator = value.strip()

    return {
        "indicator": indicator,
        "type": detect_ioc_type(indicator)
    }


def parse_iocs(values):
    """Parse a collection of indicators."""

    if not isinstance(values, list):
        raise ValueError("values must be a list.")

    return [parse_ioc(value) for value in values]
