"""
sources.py - ThreatLens input validation and threat-intelligence sources.

HOW TO ADD A NEW SOURCE (no changes to app.py needed):
  1. Write a function  get_<name>(ioc, ioc_type) -> dict  that returns the
     standard result dictionary (see `_result`).
  2. Add one entry to the SOURCES registry at the bottom of this file.

Standard result dictionary:
    {
        "source":     str,          # display name
        "verdict":    str,          # one of the VERDICT_* constants
        "risk_score": int | None,   # 0-100, or None when not applicable
        "raw_data":   dict,         # source-specific evidence
        "error":      str | None,   # human-readable error, or None
    }
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

try:  # optional: load keys from a local .env file if python-dotenv is installed
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

IOC_IP = "IP Address"
IOC_DOMAIN = "Domain"
IOC_URL = "URL"
IOC_TYPES = [IOC_IP, IOC_DOMAIN, IOC_URL]

VERDICT_MALICIOUS = "Malicious"
VERDICT_SUSPICIOUS = "Suspicious"
VERDICT_SAFE = "Safe-looking"
VERDICT_UNKNOWN = "Unknown"

REQUEST_TIMEOUT = 15  # seconds

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)


# --------------------------------------------------------------------------- #
# Helpers: validation
# --------------------------------------------------------------------------- #

def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _normalize_domain(value: str) -> str:
    """Lower-case, strip trailing dot, convert IDN (unicode) to punycode."""
    value = value.strip().lower().rstrip(".")
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return value


def detect_ioc_type(ioc: str) -> str | None:
    """Best-guess the indicator type. Returns None if it matches nothing."""
    ioc = (ioc or "").strip()
    if not ioc:
        return None
    if _is_ip(ioc):
        return IOC_IP
    if "://" in ioc:
        return IOC_URL
    if _DOMAIN_RE.match(_normalize_domain(ioc)):
        return IOC_DOMAIN
    return None


def is_valid_ioc(ioc: str, ioc_type: str) -> bool:
    """Validate an indicator against the selected type."""
    ioc = (ioc or "").strip()
    if not ioc or " " in ioc:
        return False

    if ioc_type == IOC_IP:
        try:
            # Private/loopback/reserved addresses have no public intelligence.
            return ipaddress.ip_address(ioc).is_global
        except ValueError:
            return False

    if ioc_type == IOC_DOMAIN:
        return bool(_DOMAIN_RE.match(_normalize_domain(ioc)))

    if ioc_type == IOC_URL:
        try:
            parsed = urlparse(ioc)
        except ValueError:
            return False
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname
        if _is_ip(host):
            return ipaddress.ip_address(host).is_global
        return bool(_DOMAIN_RE.match(_normalize_domain(host)))

    return False


def extract_domain(ioc: str) -> str:
    """Return the hostname of a URL, or the normalized domain/IP itself."""
    ioc = (ioc or "").strip()
    if "://" in ioc:
        try:
            host = urlparse(ioc).hostname or ""
        except ValueError:
            host = ""
        return _normalize_domain(host) if host and not _is_ip(host) else host
    if _is_ip(ioc):
        return ioc
    return _normalize_domain(ioc)


# --------------------------------------------------------------------------- #
# Helpers: results
# --------------------------------------------------------------------------- #

def _result(
    source: str,
    verdict: str = VERDICT_UNKNOWN,
    risk_score: int | None = None,
    raw_data: dict | None = None,
    error: str | None = None,
) -> dict:
    return {
        "source": source,
        "verdict": verdict,
        "risk_score": risk_score,
        "raw_data": raw_data or {},
        "error": error,
    }


def _to_iso(value: Any) -> str | None:
    """Turn a date (or a list of dates) into a readable string."""
    if isinstance(value, (list, tuple, set)):
        value = next((v for v in value if v), None)
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _to_datetime(value: Any) -> datetime | None:
    if isinstance(value, (list, tuple, set)):
        value = next((v for v in value if v), None)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        items = [str(v).strip() for v in value if v]
    else:
        items = [str(value).strip()]
    seen, out = set(), []
    for item in items:
        key = item.lower()
        if item and key not in seen:
            seen.add(key)
            out.append(item)
    return out


# --------------------------------------------------------------------------- #
# Source 1: VirusTotal
# --------------------------------------------------------------------------- #

def get_virustotal(ioc: str, ioc_type: str) -> dict:
    name = "VirusTotal"
    api_key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not api_key:
        return _result(
            name,
            error="VIRUSTOTAL_API_KEY is not set. Add it to your environment "
            "or .streamlit/secrets.toml.",
        )

    base = "https://www.virustotal.com/api/v3"
    if ioc_type == IOC_IP:
        url = f"{base}/ip_addresses/{ioc.strip()}"
    elif ioc_type == IOC_DOMAIN:
        url = f"{base}/domains/{extract_domain(ioc)}"
    elif ioc_type == IOC_URL:
        url_id = base64.urlsafe_b64encode(ioc.strip().encode()).decode().strip("=")
        url = f"{base}/urls/{url_id}"
    else:
        return _result(name, error=f"Unsupported indicator type: {ioc_type}")

    try:
        resp = requests.get(
            url, headers={"x-apikey": api_key, "accept": "application/json"},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.Timeout:
        return _result(name, error="VirusTotal request timed out. Try again shortly.")
    except requests.exceptions.ConnectionError:
        return _result(name, error="Could not connect to VirusTotal (network error).")
    except requests.exceptions.RequestException as exc:
        return _result(name, error=f"VirusTotal request failed: {exc}")

    if resp.status_code == 404:
        return _result(
            name,
            raw_data={"note": "VirusTotal has no record of this indicator yet."},
            error=None,
        )
    if resp.status_code in (401, 403):
        return _result(name, error="VirusTotal rejected the API key (unauthorized).")
    if resp.status_code == 429:
        return _result(
            name,
            error="VirusTotal rate limit reached (free keys: 4 requests/minute, "
            "500/day). Wait a minute and retry.",
        )
    if resp.status_code != 200:
        return _result(name, error=f"VirusTotal returned HTTP {resp.status_code}.")

    try:
        attrs = resp.json().get("data", {}).get("attributes", {})
    except ValueError:
        return _result(name, error="VirusTotal returned an unreadable response.")

    stats = attrs.get("last_analysis_stats") or {}
    if not stats:
        return _result(
            name,
            raw_data={"note": "No analysis statistics are available for this indicator."},
        )

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))
    reputation = attrs.get("reputation")  # may be missing

    raw: dict[str, Any] = {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "reputation": reputation,
        "total_votes": attrs.get("total_votes"),
        "categories": attrs.get("categories"),
        "last_analysis_date": _to_iso(
            datetime.fromtimestamp(attrs["last_analysis_date"], tz=timezone.utc)
            if attrs.get("last_analysis_date")
            else None
        ),
    }
    if ioc_type == IOC_IP:
        raw["as_owner"] = attrs.get("as_owner")
        raw["country"] = attrs.get("country")
    if ioc_type == IOC_URL:
        raw["title"] = attrs.get("title")
        raw["times_submitted"] = attrs.get("times_submitted")

    # Verdict. Zero detections alone is NEVER treated as "safe": we only say
    # "Safe-looking" when many engines judged it harmless AND nothing negative
    # (detections or bad reputation) exists.
    if malicious >= 3:
        verdict = VERDICT_MALICIOUS
    elif malicious >= 1 or suspicious >= 1:
        verdict = VERDICT_SUSPICIOUS
    elif harmless >= 10 and (reputation is None or reputation >= 0):
        verdict = VERDICT_SAFE
    else:
        verdict = VERDICT_UNKNOWN

    score = malicious * 10 + suspicious * 5
    if isinstance(reputation, int) and reputation < 0:
        score += min(20, abs(reputation))
    risk_score = min(100, score)

    if verdict == VERDICT_SAFE:
        raw["note"] = (
            "No detections, but absence of detections is not proof of safety."
        )
    elif malicious == 0 and suspicious == 0:
        raw["note"] = (
            "No detections, but there is too little supporting evidence to call "
            "this safe."
        )

    return _result(name, verdict, risk_score, raw)


# --------------------------------------------------------------------------- #
# Source 2: WHOIS (python-whois for domains, RDAP via ipwhois for IPs)
# --------------------------------------------------------------------------- #

def _whois_ip(ip: str, name: str) -> dict:
    try:
        from ipwhois import IPWhois
    except ImportError:
        return _result(name, error="The 'ipwhois' package is not installed.")

    try:
        data = IPWhois(ip, timeout=REQUEST_TIMEOUT).lookup_rdap(depth=1)
    except Exception as exc:  # ipwhois raises several custom exception types
        text = str(exc)
        if "timed out" in text.lower() or "timeout" in text.lower():
            return _result(name, error="WHOIS (RDAP) lookup timed out.")
        return _result(name, error=f"WHOIS (RDAP) lookup failed: {text[:200]}")

    network = data.get("network") or {}
    events = {e.get("action"): e.get("timestamp") for e in network.get("events") or []}
    raw = {
        "registrar": data.get("asn_registry"),
        "registration_date": events.get("registration"),
        "expiration_date": None,
        "updated_date": events.get("last changed"),
        "status": _as_list(network.get("status")),
        "name_servers": [],
        "network_name": network.get("name"),
        "cidr": data.get("asn_cidr") or network.get("cidr"),
        "asn": data.get("asn"),
        "asn_description": data.get("asn_description"),
        "country": network.get("country") or data.get("asn_country_code"),
        "note": "IP registration data (RDAP). It shows who owns the address "
        "block, not whether the address is safe.",
    }
    return _result(name, VERDICT_UNKNOWN, None, raw)


def _whois_domain(domain: str, name: str) -> dict:
    try:
        import whois  # python-whois
    except ImportError:
        return _result(name, error="The 'python-whois' package is not installed.")

    try:
        try:
            record = whois.whois(domain, timeout=REQUEST_TIMEOUT)
        except TypeError:  # older python-whois without a timeout argument
            record = whois.whois(domain)
    except Exception as exc:
        text = str(exc)
        low = text.lower()
        if "timed out" in low or "timeout" in low:
            return _result(name, error="WHOIS lookup timed out.")
        if "no match" in low or "not found" in low or "no whois" in low:
            return _result(
                name,
                raw_data={"note": "No WHOIS record found. The domain may be unregistered."},
            )
        return _result(name, error=f"WHOIS lookup failed: {text[:200]}")

    data = dict(record) if record else {}
    if not data or not any(data.get(k) for k in ("domain_name", "registrar", "creation_date")):
        return _result(
            name,
            raw_data={"note": "WHOIS returned no usable data (record may be private or unavailable)."},
        )

    created = data.get("creation_date")
    created_dt = _to_datetime(created)
    raw = {
        "registrar": data.get("registrar"),
        "registration_date": _to_iso(created),
        "expiration_date": _to_iso(data.get("expiration_date")),
        "updated_date": _to_iso(data.get("updated_date")),
        "status": _as_list(data.get("status")),
        "name_servers": [n.lower() for n in _as_list(data.get("name_servers"))],
        "domain_age_days": (
            (datetime.now(timezone.utc) - created_dt).days if created_dt else None
        ),
        "note": "WHOIS data is context only; it is not proof that a domain is "
        "malicious or safe.",
    }
    missing = [k for k in ("registrar", "registration_date", "expiration_date",
                           "updated_date", "status", "name_servers") if not raw.get(k)]
    if missing:
        raw["missing_fields"] = missing
    return _result(name, VERDICT_UNKNOWN, None, raw)


def get_whois(ioc: str, ioc_type: str) -> dict:
    name = "WHOIS"
    host = extract_domain(ioc)
    if not host:
        return _result(name, error="Could not determine a host to look up.")

    # URLs and domains both resolve to a host; the host may itself be an IP.
    if _is_ip(host):
        return _whois_ip(host, name)
    return _whois_domain(host, name)


# --------------------------------------------------------------------------- #
# Registry - add one entry per new source. app.py iterates over this dict.
# --------------------------------------------------------------------------- #

SOURCES = {
    "VirusTotal": get_virustotal,
    "WHOIS": get_whois,
}
