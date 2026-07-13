"""Input validation for fleetcheck-mcp.

Every value that reaches a subprocess argument or a socket call goes
through one of these validators first. The rules are deliberately strict:

* Hosts are whitelist-validated (hostname characters or a parseable IP
  address) — shell metacharacters, whitespace, and flag-like leading
  dashes are rejected. Subprocess arguments are always passed as lists
  (never ``shell=True``), so this is defence in depth, not the only line.
* Ports must be a single integer in 1..65535 — never a range or a list.
* All numeric knobs (count, timeout, max_hops) are clamped to safe bounds.

Validators raise ``ValueError`` with a human-readable message; the tool
layer converts those into ``{"ok": false, "error": ...}`` payloads.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

# Hostname labels: alphanumerics, dots, hyphens, underscores; must start
# and end with an alphanumeric character. (Underscores show up in real
# internal DNS more often than the RFCs would like.)
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?")

MAX_HOST_LENGTH = 253
MAX_SWEEP_HOSTS = 50
ALLOWED_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")


def validate_host(host: object) -> str:
    """Validate a hostname or IP address and return it normalized.

    Accepts hostnames (``store-042.example.com``), IPv4 (``10.0.0.1``) and
    IPv6 (``::1``) addresses. Rejects anything containing shell
    metacharacters, whitespace, or a leading ``-`` (which a subprocess
    could misread as a flag).

    Raises:
        ValueError: if the host is not a string or fails validation.
    """
    if not isinstance(host, str):
        raise ValueError(f"host must be a string, got {type(host).__name__}")
    host = host.strip()
    if not host:
        raise ValueError("host must not be empty")
    if len(host) > MAX_HOST_LENGTH:
        raise ValueError(f"host is too long ({len(host)} > {MAX_HOST_LENGTH} characters)")
    if host.startswith("-"):
        raise ValueError(f"invalid host {host!r}: must not start with '-'")

    # IP addresses (including IPv6 with colons) are accepted as-is.
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    if not _HOSTNAME_RE.fullmatch(host):
        raise ValueError(
            f"invalid host {host!r}: only hostnames (letters, digits, '.', '-', '_') "
            "and IP addresses are accepted"
        )
    return host


def validate_port(port: object) -> int:
    """Validate a single TCP port and return it as an int.

    fleetcheck is a diagnostics tool, not a scanner: exactly one integer
    port in 1..65535 is accepted. Ranges (``"80-443"``), lists, and
    anything else are rejected.

    Raises:
        ValueError: if the port is not a single integer in 1..65535.
    """
    if isinstance(port, bool):
        raise ValueError("port must be a single integer between 1 and 65535")
    if isinstance(port, float) and port.is_integer():
        port = int(port)
    if not isinstance(port, int):
        raise ValueError(
            f"port must be a single integer between 1 and 65535, got {port!r} "
            "(port ranges and lists are not supported — this is a diagnostics "
            "tool, not a scanner)"
        )
    if not 1 <= port <= 65535:
        raise ValueError(f"port must be between 1 and 65535, got {port}")
    return port


def validate_url(url: object) -> str:
    """Validate an http(s) URL and return it stripped.

    Only ``http://`` and ``https://`` schemes are accepted.

    Raises:
        ValueError: if the URL is not a valid http(s) URL.
    """
    if not isinstance(url, str):
        raise ValueError(f"url must be a string, got {type(url).__name__}")
    url = url.strip()
    if not url:
        raise ValueError("url must not be empty")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {parsed.scheme!r}: only http and https are allowed")
    if not parsed.netloc:
        raise ValueError(f"invalid URL {url!r}: missing host")
    return url


def validate_record_type(record_type: object) -> str:
    """Validate a DNS record type and return it uppercased.

    Raises:
        ValueError: if the record type is not one of A/AAAA/CNAME/MX/TXT/NS.
    """
    if not isinstance(record_type, str):
        raise ValueError(f"record_type must be a string, got {type(record_type).__name__}")
    record_type = record_type.strip().upper()
    if record_type not in ALLOWED_RECORD_TYPES:
        raise ValueError(
            f"unsupported record_type {record_type!r}: must be one of {', '.join(ALLOWED_RECORD_TYPES)}"
        )
    return record_type


def clamp_int(value: object, lo: int, hi: int) -> int:
    """Coerce ``value`` to an int and clamp it into [lo, hi].

    Raises:
        ValueError: if the value cannot be interpreted as a number.
    """
    if isinstance(value, bool):
        raise ValueError(f"expected a number, got {value!r}")
    try:
        number = int(float(value))  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"expected a number, got {value!r}") from exc
    return max(lo, min(hi, number))


def clamp_float(value: object, lo: float, hi: float) -> float:
    """Coerce ``value`` to a float and clamp it into [lo, hi].

    Raises:
        ValueError: if the value cannot be interpreted as a number.
    """
    if isinstance(value, bool):
        raise ValueError(f"expected a number, got {value!r}")
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"expected a number, got {value!r}") from exc
    return max(lo, min(hi, number))
