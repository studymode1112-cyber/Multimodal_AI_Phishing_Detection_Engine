"""Deterministic URL lexical & structural feature extraction.

All 24 features match the extractable subset of ``dataset6.csv`` so training
and live Streamlit inference use an identical feature space without relying
on paid APIs, private brand lists, or live browser/DOM scraping.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import pandas as pd
import tldextract

# Offline-safe extractor: avoids network lookups and read-only cache writes.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SENSITIVE_WORDS: tuple[str, ...] = (
    "confirm",
    "account",
    "banking",
    "secure",
    "ebayisapi",
    "webscr",
    "login",
    "signin",
)

COMMON_TLDS: tuple[str, ...] = (
    "com",
    "org",
    "net",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "name",
    "pro",
    "co",
    "io",
    "ai",
    "me",
    "tv",
    "cc",
    "us",
    "uk",
    "ca",
    "de",
    "fr",
    "jp",
    "au",
    "in",
    "ru",
    "cn",
    "br",
    "nl",
    "se",
    "no",
    "es",
    "it",
    "ch",
    "pl",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "club",
    "online",
    "site",
    "web",
    "app",
    "dev",
    "shop",
)

FEATURE_COLUMNS: list[str] = [
    "NumDots",
    "SubdomainLevel",
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumDashInHostname",
    "AtSymbol",
    "TildeSymbol",
    "NumUnderscore",
    "NumPercent",
    "NumQueryComponents",
    "NumAmpersand",
    "NumHash",
    "NumNumericChars",
    "IpAddress",
    "DomainInSubdomains",
    "DomainInPaths",
    "HostnameLength",
    "PathLength",
    "QueryLength",
    "DoubleSlashInPath",
    "NumSensitiveWords",
    "SubdomainLevelRT",
    "UrlLengthRT",
]

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "NumDots": "Total number of '.' characters in the URL",
    "SubdomainLevel": "Number of subdomain levels preceding the registered domain",
    "PathLevel": "Depth of '/' directory segments in the URL path",
    "UrlLength": "Total character length of the URL string",
    "NumDash": "Total number of '-' characters across the URL",
    "NumDashInHostname": "Number of '-' characters inside the hostname",
    "AtSymbol": "Binary flag indicating presence of '@' in the URL",
    "TildeSymbol": "Binary flag indicating presence of '~' in the URL",
    "NumUnderscore": "Total number of '_' characters in the URL",
    "NumPercent": "Total number of '%' percent-encoding characters",
    "NumQueryComponents": "Number of query parameters separated by '&'",
    "NumAmpersand": "Total number of '&' characters in the URL",
    "NumHash": "Binary flag indicating presence of '#' fragment marker",
    "NumNumericChars": "Total count of numeric digits (0-9) in the URL",
    "IpAddress": "Binary flag indicating raw IPv4/IPv6 address used as hostname",
    "DomainInSubdomains": "Binary flag for TLD/domain token embedded inside subdomains",
    "DomainInPaths": "Binary flag for TLD/domain pattern embedded inside the path",
    "HostnameLength": "Character length of the hostname portion",
    "PathLength": "Character length of the URL path portion",
    "QueryLength": "Character length of the URL query string",
    "DoubleSlashInPath": "Binary flag for '//' redirection sequence inside the path",
    "NumSensitiveWords": "Count of phishing-related keywords (login, verify, banking, etc.)",
    "SubdomainLevelRT": "Rule-threshold discretization of SubdomainLevel (1=low, 0=med, -1=high)",
    "UrlLengthRT": "Rule-threshold discretization of UrlLength (1=<54, 0=54..75, -1=>75)",
}


HIGH_RISK_TLDS: tuple[str, ...] = (
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".info",
    ".club",
    ".online",
    ".site",
    ".icu",
    ".buzz",
    ".work",
    ".click",
)

_FRAGMENT_RISK_WORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "confirm",
    "update",
    "account",
    "banking",
    "webscr",
    "paypal",
    "password",
    "otp",
    "kyc",
    "secure",
)

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_valid_hostname(hostname: str) -> bool:
    if not hostname or hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
        return False
    if _is_ip_address(hostname):
        return True
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    labels = ascii_host.split(".")
    if len(labels) < 2:
        return False
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return False
    tld = labels[-1]
    return len(tld) >= 2 and any(ch.isalpha() for ch in tld)


def normalize_url(raw_url: str) -> str:
    """Validate and normalize a user-supplied URL string (rejecting emails and bare tokens)."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL cannot contain whitespace.")
    if "<" in cleaned or ">" in cleaned:
        raise ValueError(
            "Input looks like an email header. Please use Email Detection instead of the URL model."
        )
    if not any(ch.isalnum() for ch in cleaned):
        raise ValueError(
            "Please enter a valid URL (standalone '#', '.', or punctuation is not valid)."
        )
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned))
    if "@" in cleaned and not has_scheme:
        raise ValueError(
            "Input looks like an email address. Please use Email Detection instead of the URL model."
        )
    if not has_scheme:
        cleaned = f"http://{cleaned}"
    parsed = urlparse(cleaned)
    hostname = parsed.hostname or ""
    if not hostname or "#" in parsed.netloc or "?" in parsed.netloc:
        raise ValueError(f"Could not parse a valid hostname from URL: {raw_url!r}")
    if not _is_valid_hostname(hostname):
        raise ValueError(f"Could not parse a valid domain or IP address from URL: {raw_url!r}")
    return cleaned


def _is_ip_address(hostname: str) -> int:
    try:
        ipaddress.ip_address(hostname)
        return 1
    except ValueError:
        return 0


def _count_sensitive_words(url_lower: str) -> int:
    return sum(url_lower.count(word) for word in SENSITIVE_WORDS)


def _has_domain_in_subdomains(subdomain: str) -> int:
    if not subdomain:
        return 0
    tokens = [tok for tok in subdomain.lower().split(".") if tok]
    tld_set = set(COMMON_TLDS)
    return int(any(tok in tld_set for tok in tokens))


def _has_domain_in_paths(path: str) -> int:
    if not path:
        return 0
    low = path.lower()
    return int(
        any(f".{tld}" in low or f"/{tld}/" in low or low.endswith(f"/{tld}") for tld in COMMON_TLDS)
    )


def extract_url_features(raw_url: str) -> dict[str, int]:
    """Extract the 24 standardized lexical/structural features from a URL."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    is_ip = _is_ip_address(hostname)
    if is_ip:
        subdomain = ""
        sub_level = 0
    else:
        ext = _TLD_EXTRACTOR(hostname)
        subdomain = ext.subdomain or ""
        sub_level = len([s for s in subdomain.split(".") if s]) if subdomain else 0

    path_level = 0 if path in ("", "/") else path.count("/")
    query_components = len([part for part in query.split("&") if part]) if query else 0
    url_len = len(url)

    sub_rt = 1 if sub_level <= 1 else (0 if sub_level == 2 else -1)
    url_rt = 1 if url_len < 54 else (0 if url_len <= 75 else -1)

    return {
        "NumDots": url.count("."),
        "SubdomainLevel": sub_level,
        "PathLevel": path_level,
        "UrlLength": url_len,
        "NumDash": url.count("-"),
        "NumDashInHostname": hostname.count("-"),
        "AtSymbol": int("@" in url),
        "TildeSymbol": int("~" in url),
        "NumUnderscore": url.count("_"),
        "NumPercent": url.count("%"),
        "NumQueryComponents": query_components,
        "NumAmpersand": url.count("&"),
        "NumHash": int("#" in url),
        "NumNumericChars": sum(ch.isdigit() for ch in url),
        "IpAddress": is_ip,
        "DomainInSubdomains": _has_domain_in_subdomains(subdomain),
        "DomainInPaths": _has_domain_in_paths(path),
        "HostnameLength": len(hostname),
        "PathLength": len(path),
        "QueryLength": len(query),
        "DoubleSlashInPath": int("//" in path),
        "NumSensitiveWords": _count_sensitive_words(url.lower()),
        "SubdomainLevelRT": sub_rt,
        "UrlLengthRT": url_rt,
    }


def extract_url_feature_frame(raw_url: str) -> pd.DataFrame:
    """Return one URL's features as a model-ready, ordered DataFrame row.

    Use this at inference time so the input schema and ordering match the
    training pipeline exactly.
    """
    features = extract_url_features(raw_url)
    return pd.DataFrame([[features[name] for name in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)


def extract_batch_features(urls: list[str]) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Extract features for a list of URLs, collecting any parse errors."""
    rows: list[dict[str, int]] = []
    errors: list[dict[str, Any]] = []
    for idx, u in enumerate(urls):
        try:
            feats = extract_url_features(u)
            rows.append(feats)
        except ValueError as exc:
            errors.append({"index": idx, "url": u, "error": str(exc)})
    df = pd.DataFrame(rows, columns=FEATURE_COLUMNS) if rows else pd.DataFrame(columns=FEATURE_COLUMNS)
    return df, errors


def evaluate_url_obfuscation_guard(
    raw_url: str,
    features: dict[str, int] | None = None,
) -> tuple[float, list[str]]:
    """Return ``(min_phishing_prob, extra_signals)`` for high-precision URL obfuscation tricks."""
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    fragment = (parsed.fragment or "").lower()
    feats = features if features is not None else extract_url_features(normalized)

    min_prob = 0.0
    extra_signals: list[str] = []
    has_high_risk_tld = any(hostname.endswith(tld) for tld in HIGH_RISK_TLDS)

    if parsed.username is not None:
        min_prob = max(min_prob, 0.90)
        extra_signals.append("Uses '@' userinfo spoofing inside URL authority")

    if feats.get("NumHash", 0) == 1:
        suspicious_fragment = any(word in fragment for word in _FRAGMENT_RISK_WORDS) or any(
            token in fragment for token in ("http://", "https://", ".com", ".tk", ".xyz", "@", "=")
        )
        if suspicious_fragment:
            min_prob = max(min_prob, 0.86)
            extra_signals.append("Contains suspicious '#' fragment payload/keyword obfuscation")
        elif has_high_risk_tld or feats.get("DomainInSubdomains") or feats.get("IpAddress"):
            min_prob = max(min_prob, 0.88)
            extra_signals.append("Combines '#' fragment obfuscation with untrusted domain indicators")

    if feats.get("DomainInSubdomains") and has_high_risk_tld:
        min_prob = max(min_prob, 0.88)
        extra_signals.append("Embeds spoofed brand/TLD label inside a high-risk domain")

    return min_prob, extra_signals


def get_url_risk_signals(features: dict[str, int], raw_url: str | None = None) -> list[str]:
    """Return human-readable risk signals triggered by the extracted URL features."""
    signals: list[str] = []
    if features["IpAddress"]:
        signals.append("Uses raw IP address instead of a domain name")
    if features["DomainInSubdomains"]:
        signals.append("Contains a TLD/domain keyword embedded in the subdomain")
    if features["NumSensitiveWords"] > 0:
        signals.append(f"Contains {features['NumSensitiveWords']} phishing-sensitive keyword(s)")
    if features["NumDashInHostname"] > 0:
        signals.append(f"Hostname contains {features['NumDashInHostname']} hyphen(s)")
    if features["SubdomainLevel"] >= 2:
        signals.append(f"Deep subdomain hierarchy (level {features['SubdomainLevel']})")
    if features["AtSymbol"]:
        signals.append("Contains '@' symbol (credential/redirect obfuscation)")
    if features["NumHash"]:
        signals.append("Contains '#' fragment marker in URL")
    if features["TildeSymbol"]:
        signals.append("Contains '~' symbol in URL")
    if features["DoubleSlashInPath"]:
        signals.append("Contains '//' inside the URL path")
    if features["NumDots"] >= 4:
        signals.append(f"High dot count ({features['NumDots']} dots)")
    if features["UrlLength"] > 75:
        signals.append(f"Long URL ({features['UrlLength']} characters)")

    if raw_url:
        try:
            _, guard_signals = evaluate_url_obfuscation_guard(raw_url, features)
            for item in guard_signals:
                if item not in signals:
                    signals.append(item)
        except ValueError:
            pass
    return signals
