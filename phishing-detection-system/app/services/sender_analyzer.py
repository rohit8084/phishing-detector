"""
Sender / Domain Spoofing Detection Service
Detects domain spoofing, lookalike domains, and suspicious sender patterns
targeting Indian enterprises.
"""

import re
import math
import logging
from typing import Dict, List, Tuple, Optional

logger = logging.getLogger(__name__)

# Known legitimate Indian enterprise domains that are commonly spoofed
LEGITIMATE_DOMAINS = {
    # Banks
    "sbi.co.in": "State Bank of India",
    "hdfcbank.com": "HDFC Bank",
    "icicibank.com": "ICICI Bank",
    "axisbank.com": "Axis Bank",
    "kotakbank.com": "Kotak Mahindra Bank",
    "pnbindia.in": "Punjab National Bank",
    "bankofbaroda.in": "Bank of Baroda",
    "canarabank.com": "Canara Bank",
    "unionbankofindia.co.in": "Union Bank of India",
    "yesbank.in": "Yes Bank",
    # Digital Payments
    "paytm.com": "Paytm",
    "phonepe.com": "PhonePe",
    "gpay.in": "Google Pay",
    "bhimupi.org.in": "BHIM UPI",
    "mobikwik.com": "MobiKwik",
    # Government
    "uidai.gov.in": "UIDAI (Aadhaar)",
    "incometax.gov.in": "Income Tax Department",
    "epfindia.gov.in": "EPFO",
    "irctc.co.in": "IRCTC",
    "mca.gov.in": "Ministry of Corporate Affairs",
    "india.gov.in": "Government of India",
    "gstn.org.in": "GST Network",
    "sebi.gov.in": "SEBI",
    "rbi.org.in": "Reserve Bank of India",
    # E-commerce / Tech
    "amazon.in": "Amazon India",
    "flipkart.com": "Flipkart",
    "myntra.com": "Myntra",
    "zomato.com": "Zomato",
    "swiggy.in": "Swiggy",
    "snapdeal.com": "Snapdeal",
    "google.com": "Google",
    "microsoft.com": "Microsoft",
    "apple.com": "Apple",
}


def _levenshtein_distance(s1: str, s2: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return _levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = range(len(s2) + 1)
    for c1 in s1:
        curr_row = [prev_row[0] + 1]
        for j, c2 in enumerate(s2):
            curr_row.append(min(prev_row[j+1] + 1, curr_row[j] + 1,
                                prev_row[j] + (c1 != c2)))
        prev_row = curr_row
    return prev_row[-1]


def _jaccard_similarity(s1: str, s2: str, ngram: int = 2) -> float:
    """N-gram Jaccard similarity."""
    def ngrams(s):
        return set(s[i:i+ngram] for i in range(len(s) - ngram + 1))
    a, b = ngrams(s1), ngrams(s2)
    if not a and not b:
        return 1.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def _extract_domain(email_or_url: str) -> str:
    """Extract domain from email address or URL."""
    email_or_url = email_or_url.strip().lower()
    # Email format: user@domain.tld
    if "@" in email_or_url:
        return email_or_url.split("@")[-1].strip()
    # URL format
    from urllib.parse import urlparse
    parsed = urlparse(email_or_url if "://" in email_or_url else f"http://{email_or_url}")
    return parsed.netloc.split(":")[0]


def _find_best_match(domain: str) -> Tuple[Optional[str], float, str]:
    """
    Find the most similar legitimate domain to a given sender domain.
    Returns (best_match_domain, similarity_score, org_name).
    """
    best_domain = None
    best_score = 0.0
    best_org = ""

    for legit_domain, org_name in LEGITIMATE_DOMAINS.items():
        # Exact match
        if domain == legit_domain:
            return legit_domain, 1.0, org_name

        legit_base = legit_domain.split(".")[0]
        domain_base = domain.split(".")[0]

        # Levenshtein on base domain
        dist = _levenshtein_distance(domain_base, legit_base)
        max_len = max(len(domain_base), len(legit_base), 1)
        lev_sim = 1.0 - (dist / max_len)

        # Jaccard on full domain
        jac_sim = _jaccard_similarity(domain, legit_domain)

        combined = 0.6 * lev_sim + 0.4 * jac_sim

        if combined > best_score:
            best_score = combined
            best_domain = legit_domain
            best_org = org_name

    return best_domain, round(best_score, 4), best_org


def _check_homograph(domain: str) -> List[str]:
    """Check for homograph/lookalike character substitutions."""
    homographs = {
        "0": "o", "1": "l", "l": "1", "rn": "m", "vv": "w",
        "3": "e", "4": "a", "5": "s", "@": "a",
    }
    issues = []
    for fake, real in homographs.items():
        if fake in domain:
            issues.append(f"Homograph character '{fake}' replacing '{real}'")
    return issues


def _check_suspicious_patterns(domain: str) -> List[str]:
    """Check for known spoofing patterns."""
    issues = []

    # Extra words appended (e.g., sbi-secure.com, hdfc-verify.in)
    spoof_patterns = [
        r'(sbi|hdfc|icici|axis|paytm|phonepe|uidai|irctc|amazon|flipkart)'
        r'[.-]?(secure|verify|login|alert|update|confirm|kyc|reward)',
    ]
    for pattern in spoof_patterns:
        if re.search(pattern, domain, re.IGNORECASE):
            issues.append(f"Domain appears to mimic a legitimate service with appended keyword")
            break

    # Hyphenated brand names
    parts = domain.replace(".com", "").replace(".in", "").replace(".co", "")
    if "-" in parts:
        brand = parts.replace("-", "")
        for legit in LEGITIMATE_DOMAINS:
            base = legit.split(".")[0]
            if base in brand and brand != base:
                issues.append(f"Hyphenated form of legitimate domain '{legit}'")
                break

    # Free hosting subdomain spoofing
    free_hosts = ["000webhostapp", "wixsite", "weebly", "blogspot", "wordpress",
                  "netlify", "vercel", "glitch", "replit", "github.io"]
    for host in free_hosts:
        if host in domain:
            issues.append(f"Hosted on free platform '{host}' (common phishing tactic)")
            break

    return issues


def analyze_sender(sender: str) -> Dict:
    """
    Full sender / domain spoofing analysis.
    """
    if not sender:
        return {
            "sender": "",
            "domain": "",
            "is_spoofed": False,
            "spoof_target": None,
            "domain_similarity_score": 0.0,
            "risk_score": 0.1,
            "reasons": ["No sender information provided"],
        }

    domain = _extract_domain(sender)
    reasons = []

    # Match against legitimate domains
    best_match, similarity, org_name = _find_best_match(domain)

    is_spoofed = False
    spoof_target = None

    # Exact match → sender is legitimate
    if similarity >= 1.0:
        return {
            "sender": sender,
            "domain": domain,
            "is_spoofed": False,
            "spoof_target": None,
            "domain_similarity_score": 1.0,
            "risk_score": 0.05,
            "reasons": [f"Verified legitimate domain: {org_name}"],
        }

    # High similarity → likely spoofing
    if 0.70 <= similarity < 1.0:
        is_spoofed = True
        spoof_target = f"{best_match} ({org_name})"
        reasons.append(f"⚠️ Domain '{domain}' closely resembles '{best_match}' ({org_name})")

    # Medium similarity
    elif 0.50 <= similarity < 0.70:
        reasons.append(f"Domain moderately similar to '{best_match}' ({org_name})")

    # Check homographs
    homo_issues = _check_homograph(domain)
    reasons.extend(homo_issues)
    if homo_issues:
        is_spoofed = True

    # Check suspicious patterns
    pattern_issues = _check_suspicious_patterns(domain)
    reasons.extend(pattern_issues)
    if pattern_issues:
        is_spoofed = True

    # Compute sender risk score
    base_score = similarity if is_spoofed else (1 - similarity) * 0.3
    if is_spoofed:
        risk_score = min(0.6 + (similarity - 0.5) * 1.0, 0.95)
    else:
        risk_score = max(0.05, 0.3 * (1 - similarity))

    risk_score = round(risk_score, 4)

    if not reasons:
        reasons.append("No spoofing indicators detected")

    return {
        "sender": sender,
        "domain": domain,
        "is_spoofed": is_spoofed,
        "spoof_target": spoof_target,
        "domain_similarity_score": similarity,
        "risk_score": risk_score,
        "reasons": reasons,
    }
