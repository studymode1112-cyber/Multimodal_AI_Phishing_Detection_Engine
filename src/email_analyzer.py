"""Email policy feature extraction, Gmail/Workspace auditing, and ML scoring.

Combines the 18 policy-grounded email/metadata rules (``canonicalize_email``,
``extract_email_and_metadata_features``, ``extract_batch_features``, ``audit_email_rules``)
with ``models.00/email.joblib`` (24-feature RandomForestClassifier, or 18-feature model if supplied).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from src.feature_extractor import FEATURE_COLUMNS as URL_FEATURE_COLUMNS
from src.feature_extractor import SENSITIVE_WORDS, extract_url_features

GMAIL_DOMAINS: frozenset[str] = frozenset({"gmail.com", "googlemail.com"})

FREE_MAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "aol.com",
        "mail.ru",
        "yandex.com",
        "protonmail.com",
    }
)

RESERVED_GMAIL_USERNAMES: frozenset[str] = frozenset({"abuse", "postmaster"})

BLOCKED_ATTACHMENT_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".bat", ".cmd", ".vbs", ".js", ".jar", ".scr", ".apk"}
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        ".xyz",
        ".top",
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".club",
        ".work",
        ".stream",
        ".men",
        ".date",
        ".faith",
        ".bid",
        ".racing",
        ".kim",
        ".click",
        ".party",
        ".cc",
        ".buzz",
        ".icu",
        ".cam",
        ".sbs",
        ".rest",
    }
)

DISPOSABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "tempmail.com",
        "10minutemail.com",
        "guerrillamail.com",
        "mailinator.com",
        "throwawaymail.com",
        "yopmail.com",
        "sharklasers.com",
        "dispostable.com",
        "temp-mail.org",
        "trashmail.com",
        "fakeinbox.com",
        "getnada.com",
    }
)

OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.fr"},
    "google": {"google.com", "gmail.com", "googlemail.com"},
    "microsoft": {"microsoft.com", "outlook.com", "live.com", "hotmail.com", "msn.com", "office.com"},
    "netflix": {"netflix.com"},
    "bankofamerica": {"bankofamerica.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citi": {"citi.com", "citibank.com"},
    "citibank": {"citibank.com", "citi.com"},
    "irs": {"irs.gov"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "twitter": {"twitter.com", "x.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
    "openai": {"openai.com"},
    "stripe": {"stripe.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "ebay": {"ebay.com"},
}

_SUBSTRING_BRANDS: frozenset[str] = frozenset(
    {
        "paypal",
        "amazon",
        "google",
        "microsoft",
        "netflix",
        "bankofamerica",
        "wellsfargo",
        "citibank",
        "facebook",
        "instagram",
        "linkedin",
        "github",
        "openai",
        "dropbox",
    }
)

DEFAULT_METADATA: dict[str, Any] = {
    "daily_sent_count": 5,
    "recipients_count": 1,
    "attachment_size_mb": 0.0,
    "attachment_ext": "none",
    "user_age": 25,
    "family_link_managed": 0,
    "inactive_years": 0.0,
    "is_bulk_automated": 0,
}

METADATA_COLUMNS: list[str] = list(DEFAULT_METADATA.keys())

FEATURE_COLUMNS: list[str] = [
    "invalid_syntax",
    "violates_length_rule",
    "has_prohibited_char",
    "invalid_start_end_dot",
    "has_consecutive_dots",
    "is_reserved_gmail_word",
    "is_ip_domain",
    "is_disposable_domain",
    "is_suspicious_tld",
    "is_brand_spoof",
    "domain_excessive_hyphens",
    "exceeds_send_limit",
    "exceeds_recipient_limit",
    "exceeds_attachment_limit",
    "has_blocked_attachment",
    "violates_age_rule",
    "is_inactive_account",
    "is_bulk_automated",
]

EMAIL_POLICY_FEATURE_COLUMNS: list[str] = FEATURE_COLUMNS

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "invalid_syntax": "Missing/multiple '@', whitespace, invalid domain format, or malformed '+' tag",
    "violates_length_rule": "Username outside 6-30 chars (@gmail.com) or >64 primary / >100 alias (Workspace)",
    "has_prohibited_char": "Disallowed symbols in username (Gmail allows only a-z, 0-9, '.'; Workspace also allows '-', '_', \"'\")",
    "invalid_start_end_dot": "Starts/ends with '.' (or non-alphanumeric at start/end for @gmail.com)",
    "has_consecutive_dots": "Contains two or more consecutive periods ('..') in username",
    "is_reserved_gmail_word": "Uses reserved Gmail username/alias ('abuse' or 'postmaster')",
    "is_ip_domain": "Uses raw IPv4 address instead of a domain name",
    "is_disposable_domain": "Uses a throwaway disposable email domain",
    "is_suspicious_tld": "Uses a high-risk top-level domain (.xyz, .tk, .top, etc.)",
    "is_brand_spoof": "Impersonates a major brand on a non-official or free webmail domain",
    "domain_excessive_hyphens": "Domain contains 2 or more hyphens (deceptive lookalike pattern)",
    "exceeds_send_limit": "Exceeds 24h outgoing cap (>500 for @gmail.com, >2000 for Workspace)",
    "exceeds_recipient_limit": "Exceeds 100 recipients per message",
    "exceeds_attachment_limit": "Direct attachment exceeds 25 MB limit",
    "has_blocked_attachment": "Contains blocked executable/script attachment (.exe, .bat, .cmd, .vbs, .js, .jar, .scr, .apk), including in .zip",
    "violates_age_rule": "Account holder under minimum age (13) without Google Family Link management",
    "is_inactive_account": "Account inactive for >= 2 years (subject to Google deletion policy)",
    "is_bulk_automated": "Automated bulk sending, scraping, or multi-account spam filter bypass",
}

_RE_DISPLAY_ADDR = re.compile(r"^([^<>]+)\s+<\s*([^<>]*)\s*>$")
_RE_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_RE_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_RE_TLD = re.compile(r"^[a-z]{2,}$")
_RE_GMAIL_BASE = re.compile(r"^[a-z0-9.]+$")
_RE_GMAIL_TAG = re.compile(r"^[a-z0-9-]+$")
_RE_WORKSPACE_BASE = re.compile(r"^[a-z0-9._'-]+$")
_RE_WORKSPACE_TAG = re.compile(r"^[a-z0-9._'-]+$")
_RE_EMBEDDED_EMAIL = re.compile(r"[a-z0-9._'-]+@[a-z0-9.-]+\.[a-z]{2,}")


def extract_display_and_email(raw_email: Any) -> tuple[str, str]:
    """Return ``(display_name_lower, email_addr_lower)`` from a raw sender string."""
    if raw_email is None or pd.isna(raw_email):
        return "", ""
    text = str(raw_email).strip()
    match = _RE_DISPLAY_ADDR.match(text)
    if match:
        display_name = match.group(1).strip().strip("\"'").strip().lower()
        addr = match.group(2).strip().lower()
        return display_name, addr
    return "", text.lower()


def extract_email_address(raw_email: Any) -> str:
    """Normalize input string and extract raw email address (case-insensitive)."""
    _, addr = extract_display_and_email(raw_email)
    return addr


def _is_valid_ipv4(host: str) -> bool:
    if not _RE_IPV4.match(host):
        return False
    return all(0 <= int(part) <= 255 for part in host.split("."))


def _is_valid_domain(domain: str) -> bool:
    if not domain or "." not in domain or ".." in domain:
        return False
    if domain.startswith(".") or domain.endswith("."):
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    if not _RE_TLD.match(labels[-1]):
        return False
    return all(bool(_RE_DOMAIN_LABEL.match(lbl)) for lbl in labels)


def is_blocked_attachment(attachment_ext: Any) -> bool:
    """Return True if attachment (or archived entry inside .zip) has a blocked executable type."""
    if attachment_ext is None or pd.isna(attachment_ext):
        return False
    raw = str(attachment_ext).strip().lower()
    if not raw or raw == "none":
        return False
    parts = [p for p in re.split(r"[:/\\(),;\s]+", raw) if p]
    for part in parts:
        for ext in BLOCKED_ATTACHMENT_EXTENSIONS:
            if part == ext or part.endswith(ext):
                return True
    return False


def _detect_brand_spoof(canonical_base: str, raw_base: str, domain: str) -> bool:
    domain_tokens = set(t for t in re.split(r"[^a-z0-9]+", domain) if t)
    user_tokens = set(t for t in re.split(r"[^a-z0-9]+", raw_base) if t)

    for brand, legit_domains in OFFICIAL_DOMAINS.items():
        domain_hit = brand in domain if brand in _SUBSTRING_BRANDS else brand in domain_tokens
        if domain_hit:
            if not any(domain == d or domain.endswith("." + d) for d in legit_domains):
                return True

        if domain in FREE_MAIL_DOMAINS:
            user_hit = brand in canonical_base if brand in _SUBSTRING_BRANDS else brand in user_tokens
            if user_hit:
                return True

    return False


def _detect_display_name_spoof(display_name: str, parsed_email: str, domain: str) -> tuple[bool, bool]:
    """Detect mismatched email-in-display-name and official brand impersonation in display name."""
    if not display_name:
        return False, False

    embedded = _RE_EMBEDDED_EMAIL.findall(display_name)
    email_in_name = any(emb != parsed_email for emb in embedded)
    if not email_in_name and "@" in display_name:
        loose = re.findall(r"\S+@\S+", display_name)
        email_in_name = any(tok.strip("\"'<>(),;:") != parsed_email for tok in loose)

    brand_in_name = False
    disp_tokens = set(t for t in re.split(r"[^a-z0-9]+", display_name) if t)
    for brand, legit_domains in OFFICIAL_DOMAINS.items():
        brand_hit = brand in display_name if brand in _SUBSTRING_BRANDS else brand in disp_tokens
        if brand_hit and domain:
            if not any(domain == d or domain.endswith("." + d) for d in legit_domains):
                brand_in_name = True
                break

    return email_in_name, brand_in_name


def canonicalize_email(raw_email: Any) -> dict[str, Any]:
    """Parse an email address and return normalized routing/canonical components."""
    display_name, addr = extract_display_and_email(raw_email)
    if not addr or re.search(r"\s", addr) or addr.count("@") != 1:
        return {
            "display_name": display_name,
            "parsed_email": addr,
            "canonical_email": addr,
            "local_part": "",
            "base_local": "",
            "plus_tag": "",
            "domain": "",
            "is_gmail": False,
            "has_plus_tag": False,
            "valid_basic_structure": False,
        }

    local_part, domain = addr.split("@", 1)
    if not local_part or not domain:
        return {
            "display_name": display_name,
            "parsed_email": addr,
            "canonical_email": addr,
            "local_part": local_part,
            "base_local": local_part,
            "plus_tag": "",
            "domain": domain,
            "is_gmail": domain in GMAIL_DOMAINS,
            "has_plus_tag": False,
            "valid_basic_structure": False,
        }

    is_gmail = domain in GMAIL_DOMAINS
    has_plus = "+" in local_part
    if has_plus:
        base_local, plus_tag = local_part.split("+", 1)
    else:
        base_local, plus_tag = local_part, ""

    if is_gmail:
        canonical_base = base_local.replace(".", "")
        canonical_email = f"{canonical_base}@gmail.com" if canonical_base else ""
    else:
        canonical_base = base_local
        canonical_email = f"{canonical_base}@{domain}" if canonical_base else ""

    return {
        "display_name": display_name,
        "parsed_email": addr,
        "canonical_email": canonical_email,
        "local_part": local_part,
        "base_local": base_local,
        "canonical_base": canonical_base,
        "plus_tag": plus_tag,
        "domain": domain,
        "is_gmail": is_gmail,
        "has_plus_tag": has_plus,
        "valid_basic_structure": True,
    }


def _safe_float(value: Any, default: float) -> float:
    if value is None or pd.isna(value):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int) -> int:
    if value is None or pd.isna(value):
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def extract_email_and_metadata_features(
    email: Any,
    daily_sent_count: Any = DEFAULT_METADATA["daily_sent_count"],
    recipients_count: Any = DEFAULT_METADATA["recipients_count"],
    attachment_size_mb: Any = DEFAULT_METADATA["attachment_size_mb"],
    attachment_ext: Any = DEFAULT_METADATA["attachment_ext"],
    user_age: Any = DEFAULT_METADATA["user_age"],
    family_link_managed: Any = DEFAULT_METADATA["family_link_managed"],
    inactive_years: Any = DEFAULT_METADATA["inactive_years"],
    is_bulk_automated: Any = DEFAULT_METADATA["is_bulk_automated"],
) -> dict[str, int]:
    """Extract the 18 policy-grounded features from an email address and usage metadata."""
    parsed = canonicalize_email(email)
    addr = parsed["parsed_email"]
    display_name = parsed.get("display_name", "")
    local_part = parsed["local_part"]
    base_local = parsed["base_local"]
    canonical_base = parsed.get("canonical_base", base_local)
    plus_tag = parsed["plus_tag"]
    domain = parsed["domain"]
    is_gmail = parsed["is_gmail"]
    has_plus = parsed["has_plus_tag"]

    sent_cnt = _safe_int(daily_sent_count, DEFAULT_METADATA["daily_sent_count"])
    recip_cnt = _safe_int(recipients_count, DEFAULT_METADATA["recipients_count"])
    att_mb = _safe_float(attachment_size_mb, DEFAULT_METADATA["attachment_size_mb"])
    age = _safe_int(user_age, DEFAULT_METADATA["user_age"])
    family_link = int(_safe_int(family_link_managed, 0) > 0)
    inactive = _safe_float(inactive_years, DEFAULT_METADATA["inactive_years"])
    bulk_flag = int(_safe_int(is_bulk_automated, 0) > 0)

    is_ip_domain = int(_is_valid_ipv4(domain))
    valid_domain = _is_valid_domain(domain)

    invalid_plus_tag = False
    if has_plus:
        if not plus_tag:
            invalid_plus_tag = True
        elif is_gmail:
            invalid_plus_tag = not bool(_RE_GMAIL_TAG.match(plus_tag))
        else:
            invalid_plus_tag = not bool(_RE_WORKSPACE_TAG.match(plus_tag))

    invalid_syntax = int(
        (not parsed["valid_basic_structure"])
        or (not valid_domain and not is_ip_domain)
        or (not base_local)
        or invalid_plus_tag
    )

    if not parsed["valid_basic_structure"] or not base_local:
        violates_length = 1
        has_prohibited_char = 0
        invalid_start_end = 0
        consecutive_dots = 0
        reserved_word = 0
    elif is_gmail:
        violates_length = int(
            len(base_local) < 6
            or len(base_local) > 30
            or len(canonical_base) < 6
            or len(local_part) > 100
        )
        has_prohibited_char = int(not bool(_RE_GMAIL_BASE.match(base_local)))
        invalid_start_end = int(not (base_local[0].isalnum() and base_local[-1].isalnum()))
        consecutive_dots = int(".." in local_part)
        reserved_word = int(canonical_base in RESERVED_GMAIL_USERNAMES)
    else:
        violates_length = int(len(base_local) > 64 or len(local_part) > 100 or len(addr) > 254)
        has_prohibited_char = int(not bool(_RE_WORKSPACE_BASE.match(base_local)))
        invalid_start_end = int(base_local.startswith(".") or base_local.endswith("."))
        consecutive_dots = int(".." in local_part)
        reserved_word = 0

    is_disposable = int(domain in DISPOSABLE_DOMAINS)
    is_susp_tld = int(any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS))
    email_in_name, brand_in_name = _detect_display_name_spoof(display_name, addr, domain)
    is_spoof = int(
        (bool(domain) and _detect_brand_spoof(canonical_base, base_local, domain))
        or email_in_name
        or brand_in_name
    )
    excessive_hyphens = int(domain.count("-") >= 2)

    send_cap = 500 if is_gmail else 2000
    exceeds_send = int(sent_cnt > send_cap)
    exceeds_recip = int(recip_cnt > 100)
    exceeds_att = int(att_mb > 25.0)
    blocked_att = int(is_blocked_attachment(attachment_ext))
    violates_age = int(age < 13 and family_link == 0)
    inactive_risk = int(inactive >= 2.0)

    return {
        "invalid_syntax": invalid_syntax,
        "violates_length_rule": violates_length,
        "has_prohibited_char": has_prohibited_char,
        "invalid_start_end_dot": invalid_start_end,
        "has_consecutive_dots": consecutive_dots,
        "is_reserved_gmail_word": reserved_word,
        "is_ip_domain": is_ip_domain,
        "is_disposable_domain": is_disposable,
        "is_suspicious_tld": is_susp_tld,
        "is_brand_spoof": is_spoof,
        "domain_excessive_hyphens": excessive_hyphens,
        "exceeds_send_limit": exceeds_send,
        "exceeds_recipient_limit": exceeds_recip,
        "exceeds_attachment_limit": exceeds_att,
        "has_blocked_attachment": blocked_att,
        "violates_age_rule": violates_age,
        "is_inactive_account": inactive_risk,
        "is_bulk_automated": bulk_flag,
    }


def extract_batch_features(df: pd.DataFrame) -> pd.DataFrame:
    """Extract policy features across a DataFrame containing an 'email' column and optional metadata."""
    if "email" not in df.columns:
        raise ValueError("Input DataFrame must contain an 'email' column.")

    emails = df["email"].tolist()
    n = len(emails)

    def _col(name: str) -> list[Any]:
        if name in df.columns:
            return df[name].tolist()
        return [DEFAULT_METADATA[name]] * n

    records = [
        extract_email_and_metadata_features(
            email=em,
            daily_sent_count=sent,
            recipients_count=recip,
            attachment_size_mb=att_mb,
            attachment_ext=att_ext,
            user_age=age,
            family_link_managed=fam,
            inactive_years=inact,
            is_bulk_automated=bulk,
        )
        for em, sent, recip, att_mb, att_ext, age, fam, inact, bulk in zip(
            emails,
            _col("daily_sent_count"),
            _col("recipients_count"),
            _col("attachment_size_mb"),
            _col("attachment_ext"),
            _col("user_age"),
            _col("family_link_managed"),
            _col("inactive_years"),
            _col("is_bulk_automated"),
        )
    ]
    return pd.DataFrame(records, columns=FEATURE_COLUMNS, index=df.index)


def audit_email_rules(
    email: Any,
    daily_sent_count: Any = DEFAULT_METADATA["daily_sent_count"],
    recipients_count: Any = DEFAULT_METADATA["recipients_count"],
    attachment_size_mb: Any = DEFAULT_METADATA["attachment_size_mb"],
    attachment_ext: Any = DEFAULT_METADATA["attachment_ext"],
    user_age: Any = DEFAULT_METADATA["user_age"],
    family_link_managed: Any = DEFAULT_METADATA["family_link_managed"],
    inactive_years: Any = DEFAULT_METADATA["inactive_years"],
    is_bulk_automated: Any = DEFAULT_METADATA["is_bulk_automated"],
) -> dict[str, Any]:
    """Return human-readable Gmail/Workspace rule breakdown for UI & testing."""
    parsed = canonicalize_email(email)
    feats = extract_email_and_metadata_features(
        email=email,
        daily_sent_count=daily_sent_count,
        recipients_count=recipients_count,
        attachment_size_mb=attachment_size_mb,
        attachment_ext=attachment_ext,
        user_age=user_age,
        family_link_managed=family_link_managed,
        inactive_years=inactive_years,
        is_bulk_automated=is_bulk_automated,
    )

    violations = [FEATURE_DESCRIPTIONS[col] for col in FEATURE_COLUMNS if feats[col] == 1]

    notes: list[str] = []
    if parsed["valid_basic_structure"]:
        if parsed["is_gmail"]:
            if (
                "." in parsed["base_local"]
                and not feats["has_consecutive_dots"]
                and not feats["invalid_start_end_dot"]
            ):
                notes.append(
                    f"Gmail Dot (.) Rule applied: routes identically to {parsed['canonical_email']}"
                )
            if parsed["has_plus_tag"] and not feats["invalid_syntax"]:
                notes.append(
                    f"Plus (+) Addressing allowed: +{parsed['plus_tag']} routes to {parsed['canonical_email']}"
                )
        else:
            notes.append(
                "Google Workspace / Custom Domain rules applied (up to 64 primary / 100 alias chars; '-', '_', apostrophe allowed; dots remain distinct)"
            )
            if parsed["has_plus_tag"] and not feats["invalid_syntax"]:
                notes.append(f"Subaddress tag +{parsed['plus_tag']} recognized")

    age = _safe_int(user_age, DEFAULT_METADATA["user_age"])
    family_link = _safe_int(family_link_managed, 0) > 0
    if age < 13 and family_link:
        notes.append("Under-13 account permitted under Google Family Link management")

    account_type = (
        "Invalid Email Format"
        if not parsed["valid_basic_structure"]
        else ("Standard Gmail (@gmail.com)" if parsed["is_gmail"] else "Custom Domain / Google Workspace")
    )

    email_in_name, brand_in_name = _detect_display_name_spoof(
        parsed.get("display_name", ""),
        parsed["parsed_email"],
        parsed["domain"],
    )
    if email_in_name and "Spoofed email address embedded inside the display name" not in violations:
        violations.insert(0, "Spoofed email address embedded inside the display name")
    elif brand_in_name and "Display name impersonates a brand on an unofficial domain" not in violations:
        violations.insert(0, "Display name impersonates a brand on an unofficial domain")

    return {
        "parsed_email": parsed["parsed_email"],
        "canonical_email": parsed["canonical_email"],
        "account_type": account_type,
        "features": feats,
        "violations": violations,
        "notes": notes,
    }


def extract_email_url_features(raw_sender: str) -> dict[str, int]:
    """Extract the 24 URL-compatible features expected by ``models.00/email.joblib``."""
    parsed = canonicalize_email(raw_sender)
    domain = parsed["domain"]
    addr = parsed["parsed_email"]
    if not domain or (not _is_valid_domain(domain) and not _is_valid_ipv4(domain)):
        raise ValueError("Please enter a valid email address.")
    low = str(raw_sender).strip().lower()
    features = extract_url_features(f"http://{domain}")
    features["AtSymbol"] = max(0, low.count("@") - 1)
    features["TildeSymbol"] = int("~" in low)
    features["NumUnderscore"] = low.count("_")
    features["NumPercent"] = low.count("%")
    features["NumAmpersand"] = low.count("&")
    features["NumHash"] = low.count("#")
    features["NumNumericChars"] = sum(ch.isdigit() for ch in low)
    features["NumSensitiveWords"] = sum(low.count(word) for word in SENSITIVE_WORDS)
    if _is_valid_ipv4(domain):
        features["IpAddress"] = 1
    elif addr and features["AtSymbol"] == 0 and "@" in parsed.get("display_name", ""):
        features["AtSymbol"] = 1
    return features


def resolve_default_email_model_path(models_dir: Path, root_dir: Path | None = None) -> Path:
    """Resolve ``models.00/email.joblib`` (with ``models/email.joblib`` fallback)."""
    base_root = root_dir or models_dir.parent
    primary = base_root / "models.00" / "email.joblib"
    if primary.exists():
        return primary
    fallback = models_dir / "email.joblib"
    if fallback.exists():
        return fallback
    return primary


def validate_email_model_schema(
    estimator: Any,
    saved_columns: list[str] | None = None,
    model_label: str = "Email model",
) -> str:
    """Support ``models.00/email.joblib`` (24 features) or 18-feature policy model."""
    raw_cols = saved_columns if saved_columns is not None else getattr(estimator, "feature_names_in_", None)
    cols = [str(c) for c in raw_cols] if raw_cols is not None else []
    n_feats = getattr(estimator, "n_features_in_", None)

    if cols == list(URL_FEATURE_COLUMNS) or set(cols) == set(URL_FEATURE_COLUMNS) or n_feats == len(URL_FEATURE_COLUMNS):
        return "email_24"
    if cols == list(FEATURE_COLUMNS) or set(cols) == set(FEATURE_COLUMNS) or n_feats == len(FEATURE_COLUMNS):
        return "email_18"

    raise ValueError(
        f"{model_label} expects {n_feats} features (supported: 24 email.joblib features or 18 policy email features)."
    )


def score_email_input(
    raw_sender: Any,
    estimator: Any,
    threshold: float = 0.5,
    saved_columns: list[str] | None = None,
    model_label: str = "Email model",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate email input, run ``audit_email_rules``, and score with ``models.00/email.joblib``."""
    raw_text = "" if raw_sender is None else str(raw_sender).strip()
    if not raw_text:
        raise ValueError("Please enter an email address or sender header.")
    if not any(ch.isalnum() for ch in raw_text):
        raise ValueError("Please enter a valid email address (standalone '.', '#', or punctuation is not valid).")
    if re.match(r"^(?:https?|ftp)://", raw_text.lower()) or "@" not in raw_text:
        raise ValueError(
            "Please enter a valid email address (e.g. user@example.com or Name <user@domain.com>). Use the URL tab for websites."
        )

    schema_kind = validate_email_model_schema(estimator, saved_columns=saved_columns, model_label=model_label)
    meta = {**DEFAULT_METADATA, **(metadata or {})}
    audit = audit_email_rules(raw_text, **meta)
    feats_18 = audit["features"]
    parsed = canonicalize_email(raw_text)
    domain = parsed["domain"]

    if feats_18["invalid_syntax"]:
        raise ValueError(
            audit["violations"][0]
            if audit["violations"]
            else "Invalid email address syntax or domain format."
        )

    classes = list(getattr(estimator, "classes_", []))
    if schema_kind == "email_24":
        feats_24 = extract_email_url_features(raw_text)
        ordered = list(URL_FEATURE_COLUMNS)
        frame = pd.DataFrame([{col: feats_24[col] for col in ordered}], columns=ordered)
        model_input: Any = frame if hasattr(estimator, "feature_names_in_") else frame.to_numpy(dtype=np.float32)
    else:
        ordered = list(saved_columns) if saved_columns else list(FEATURE_COLUMNS)
        frame = pd.DataFrame([{col: feats_18[col] for col in ordered}], columns=ordered)
        model_input = frame if hasattr(estimator, "feature_names_in_") else frame.to_numpy(dtype=np.float32)

    if hasattr(estimator, "predict_proba"):
        probs = np.asarray(estimator.predict_proba(model_input))
        pos_idx = classes.index(1) if 1 in classes else -1
        ml_prob = float(np.clip(probs[0, pos_idx], 0.0, 1.0))
    else:
        pred = estimator.predict(model_input)[0]
        ml_prob = 1.0 if str(pred).lower() in {"1", "phishing", "fake"} else 0.0

    # Combine ML output with the 18 extracted policy/spoofing flags + display-name checks
    has_violation = bool(audit["violations"])
    if has_violation:
        final_prob = max(ml_prob, 0.90)
    elif (
        domain
        and any(
            domain == official or domain.endswith(f".{official}")
            for legits in OFFICIAL_DOMAINS.values()
            for official in legits
        )
        and domain not in FREE_MAIL_DOMAINS
        and ml_prob < 0.65
    ):
        final_prob = min(ml_prob, 0.20)
    else:
        final_prob = ml_prob

    prediction = int(final_prob >= float(threshold))
    return {
        "schema": schema_kind,
        "prediction": prediction,
        "probability": float(final_prob),
        "threshold": float(threshold),
        "features": feats_18,
        "signals": audit["violations"],
        "notes": audit["notes"],
        "canonical_email": audit["canonical_email"],
        "account_type": audit["account_type"],
        "parsed": parsed,
    }
