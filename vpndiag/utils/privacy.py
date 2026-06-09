"""Data sanitization utilities for diagnostic reports.

All helpers are pure functions; they never mutate their input.
"""

from __future__ import annotations

import copy
import re

# Fields whose values are treated as sensitive when encountered during a
# recursive dict walk performed by :func:`sanitize_report`.
_SENSITIVE_FIELDS: dict[str, str] = {
    "ip": "ip",
    "ip_address": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "source_ip": "ip",
    "dest_ip": "ip",
    "gateway": "ip",
    "dns_server": "ip",
    "server_ip": "ip",
    "mac": "mac",
    "mac_address": "mac",
    "bssid": "mac",
    "ssid": "ssid",
    "network_name": "ssid",
}

# Compiled patterns used by the redaction helpers.
_IPV4_RE = re.compile(
    r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$"
)
_IPV6_RE = re.compile(
    r"^([0-9a-fA-F:]*:[0-9a-fA-F]*):([0-9a-fA-F:]+)$"
)
_MAC_RE = re.compile(
    r"^([0-9a-fA-F]{2}[:\-]"
    r"[0-9a-fA-F]{2}[:\-]"
    r"[0-9a-fA-F]{2})"
    r"[:\-][0-9a-fA-F]{2}"
    r"[:\-][0-9a-fA-F]{2}"
    r"[:\-][0-9a-fA-F]{2}$"
)


def redact_ip(ip: str) -> str:
    """Redact the host portion of an IP address.

    * IPv4: replaces the last octet with ``xxx``.
    * IPv6: replaces the last four groups with ``xxxx``.
    * Unrecognised strings are returned unchanged.
    """

    # Try IPv4 first.
    m = _IPV4_RE.match(ip.strip())
    if m:
        return f"{m.group(1)}.xxx"

    # Simple IPv6 heuristic: must contain at least two colons.
    stripped = ip.strip()
    if stripped.count(":") >= 2:
        parts = stripped.split(":")
        if len(parts) >= 5:
            kept = parts[: len(parts) - 4]
            redacted = ["xxxx"] * 4
            return ":".join(kept + redacted)

    return ip


def redact_mac(mac: str) -> str:
    """Redact the last three octets of a MAC address.

    Supports both colon and hyphen separators.  Unrecognised strings
    are returned unchanged.
    """

    m = _MAC_RE.match(mac.strip())
    if m:
        sep = ":" if ":" in mac else "-"
        return f"{m.group(1)}{sep}xx{sep}xx{sep}xx"
    return mac


def sanitize_ssid(ssid: str) -> str:
    """Return a truncated SSID to avoid leaking network names.

    If *ssid* is longer than three characters the result is the first
    three characters followed by ``***``.  Shorter strings are returned
    as-is because they carry minimal entropy.
    """

    if len(ssid) > 3:
        return ssid[:3] + "***"
    return ssid


def _sanitize_value(value: str, kind: str) -> str:
    """Apply the appropriate redaction function based on *kind*."""

    if kind == "ip":
        return redact_ip(value)
    if kind == "mac":
        return redact_mac(value)
    if kind == "ssid":
        return sanitize_ssid(value)
    return value


def sanitize_report(data: dict) -> dict:
    """Deep-walk *data* and redact values of known sensitive fields.

    Returns a new dict; the original is never mutated.  Nested dicts
    and lists of dicts are handled recursively.
    """

    result = copy.deepcopy(data)
    _walk(result)
    return result


def _walk(obj: object) -> None:
    """Recursively redact sensitive fields in place."""

    if isinstance(obj, dict):
        for key in obj:
            lower_key = key.lower()
            if lower_key in _SENSITIVE_FIELDS and isinstance(obj[key], str):
                obj[key] = _sanitize_value(obj[key], _SENSITIVE_FIELDS[lower_key])
            else:
                _walk(obj[key])
    elif isinstance(obj, list):
        for item in obj:
            _walk(item)
