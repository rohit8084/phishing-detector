"""
URL & Domain Risk Analysis Service
Extracts features from URLs and classifies them as Safe/Suspicious/Malicious.
Uses a Random Forest classifier (if trained) or rule-based scoring (demo).
"""

import re
import math
import logging
import ipaddress
from typing import Dict, List, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ─── Feature Definitions ──────────────────────────────────────────────────────

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "paypal", "ebay", "amazon", "apple", "microsoft",
    "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe",
    "gpay", "upi", "aadhaar", "uidai", "irctc", "epfo", "incometax",
    "confirm", "validate", "suspend", "alert", "click", "free",
    "win", "prize", "gift", "lottery", "reward", "bonus", "cash",
    "wallet", "recharge", "lucky", "selected",
]

TRUSTED_TLDS = {".com", ".org", ".gov", ".edu", ".in", ".co.in", ".gov.in", ".ac.in"}
SUSPICIOUS_TLDS = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".biz",
                    ".info", ".top", ".club", ".online", ".site", ".icu", ".live"}

# Known legitimate Indian domains (spoofing targets)
LEGITIMATE_DOMAINS = [
    "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "paytm.com", "phonepe.com", "gpay.in", "upi.gov.in",
    "irctc.co.in", "uidai.gov.in", "incometax.gov.in", "epfindia.gov.in",
    "amazon.in", "flipkart.com", "zomato.com", "swiggy.com",
    "ola.in", "uber.com", "myntra.com", "naukri.com",
    "google.com", "microsoft.com", "apple.com", "facebook.com",
]


def _has_ip_address(url: str) -> bool:
    """Check if URL host is an IP address."""
    try:
        parsed = urlparse(url)
        host = parsed.netloc.split(":")[0]
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _calculate_entropy(s: str) -> float:
    """Shannon entropy for detecting algorithmically generated domains."""
    if not s:
        return 0.0
    prob = [float(s.count(c)) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob if p > 0)


def _count_subdomains(parsed_url) -> int:
    """Count subdomain levels."""
    host = parsed_url.netloc.split(":")[0]
    parts = host.split(".")
    return max(0, len(parts) - 2)


def extract_url_features(url: str) -> Dict:
    """Extract a rich feature set from a URL for classification."""
    try:
        parsed = urlparse(url if url.startswith("http") else f"http://{url}")
    except Exception:
        return {}

    hostname = parsed.netloc.split(":")[0].lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full = url.lower()

    # Count suspicious keywords in URL
    kw_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full)

    # TLD check
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            suspicious_tld = True
            break
    else:
        suspicious_tld = False

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_query_params": len(parsed.query.split("&")) if parsed.query else 0,
        "has_ip_address": int(_has_ip_address(url)),
        "has_https": int(parsed.scheme == "https"),
        "has_at_symbol": int("@" in url),
        "has_double_slash": int("//" in path),
        "num_subdomains": _count_subdomains(parsed),
        "suspicious_keyword_count": kw_hits,
        "suspicious_tld": int(suspicious_tld),
        "hostname_entropy": round(_calculate_entropy(hostname), 3),
        "path_length": len(path),
        "has_port": int(bool(parsed.port)),
        "is_shortened": int(any(s in hostname for s in ["bit.ly", "t.co", "goo.gl", "tinyurl"])),
        "num_special_chars": len(re.findall(r'[!#$%^&*()+={}|<>?]', url)),
    }
    return features


def _rule_based_url_score(features: Dict, url: str) -> Tuple[float, List[str]]:
    """
    Rule-based scoring when ML model is not available.
    Returns (raw_score, reasons).
    """
    score = 0.0
    reasons = []

    if features.get("has_ip_address"):
        score += 4.0
        reasons.append("URL uses IP address instead of domain name")

    if not features.get("has_https"):
        score += 2.0
        reasons.append("No HTTPS (insecure connection)")

    if features.get("url_length", 0) > 100:
        score += 2.0
        reasons.append(f"Unusually long URL ({features['url_length']} chars)")
    elif features.get("url_length", 0) > 75:
        score += 1.0

    if features.get("num_dots", 0) > 4:
        score += 2.0
        reasons.append(f"Excessive dots in URL ({features['num_dots']})")

    if features.get("num_subdomains", 0) > 2:
        score += 2.5
        reasons.append(f"Suspicious subdomain depth ({features['num_subdomains']} levels)")

    if features.get("has_at_symbol"):
        score += 3.5
        reasons.append("@ symbol in URL (credential bypass trick)")

    if features.get("suspicious_keyword_count", 0) >= 3:
        score += float(features["suspicious_keyword_count"]) * 0.8
        reasons.append(f"Contains {features['suspicious_keyword_count']} suspicious keywords")
    elif features.get("suspicious_keyword_count", 0) >= 1:
        score += float(features["suspicious_keyword_count"]) * 0.4

    if features.get("suspicious_tld"):
        score += 3.0
        reasons.append("Suspicious top-level domain (.xyz, .tk, etc.)")

    if features.get("hostname_entropy", 0) > 3.8:
        score += 2.0
        reasons.append("High domain entropy (possibly algorithmically generated)")

    if features.get("is_shortened"):
        score += 1.5
        reasons.append("URL shortener detected (hides true destination)")

    if features.get("has_port"):
        score += 1.0
        reasons.append("Non-standard port in URL")

    if features.get("has_double_slash"):
        score += 1.5
        reasons.append("Double slash in path (redirect trick)")

    return score, reasons


def _normalize_url_score(raw: float) -> float:
    k = 0.3
    mid = 6.0
    return round(min(max(1.0 / (1.0 + math.exp(-k * (raw - mid))), 0.0), 1.0), 4)


def _label_from_score(score: float) -> str:
    if score >= 0.65:
        return "Malicious"
    elif score >= 0.35:
        return "Suspicious"
    return "Safe"


def analyze_url(url: str) -> Dict:
    """Analyze a single URL and return risk assessment."""
    features = extract_url_features(url)
    if not features:
        return {
            "url": url,
            "risk_score": 0.5,
            "label": "Suspicious",
            "features": {},
            "reasons": ["Could not parse URL properly"],
        }

    # Try trained Random Forest model
    from pathlib import Path
    import joblib
    model_path = Path(__file__).parent.parent.parent / "ml" / "saved_models" / "url_classifier.pkl"
    if model_path.exists():
        try:
            model = joblib.load(str(model_path))
            feature_order = [
                "url_length", "hostname_length", "num_dots", "num_hyphens",
                "num_underscores", "num_slashes", "num_query_params",
                "has_ip_address", "has_https", "has_at_symbol",
                "suspicious_keyword_count", "suspicious_tld",
                "hostname_entropy", "is_shortened", "num_subdomains",
            ]
            import numpy as np
            X = np.array([[features.get(f, 0) for f in feature_order]])
            proba = model.predict_proba(X)[0]
            risk_score = round(float(proba[1]), 4)
            _, reasons = _rule_based_url_score(features, url)
            label = _label_from_score(risk_score)
            return {"url": url, "risk_score": risk_score, "label": label,
                    "features": features, "reasons": reasons}
        except Exception as e:
            logger.warning(f"URL ML model load failed: {e}; using rule-based")

    raw_score, reasons = _rule_based_url_score(features, url)
    risk_score = _normalize_url_score(raw_score)
    label = _label_from_score(risk_score)

    return {
        "url": url,
        "risk_score": risk_score,
        "label": label,
        "features": features,
        "reasons": reasons if reasons else ["No major risk indicators detected"],
    }


def analyze_urls(urls: List[str]) -> List[Dict]:
    """Analyze a list of URLs."""
    return [analyze_url(url) for url in urls if url.strip()]


def extract_urls_from_text(text: str) -> List[str]:
    """Extract all URLs from email body text."""
    url_pattern = re.compile(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        re.IGNORECASE
    )
    urls = url_pattern.findall(text)
    # Clean trailing punctuation
    cleaned = [u.rstrip(".,;:)\"'") for u in urls]
    return list(set(cleaned))
