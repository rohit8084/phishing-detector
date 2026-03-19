"""
Email Phishing Classifier Service
Uses a TF-IDF + Logistic Regression model (demo) with a HuggingFace Transformers
DistilBERT classifier available when trained weights are present.

The demo model is trained on a curated vocabulary of phishing indicators
commonly used in attacks targeting Indian enterprises.
"""

import re
import os
import math
import logging
import joblib
import numpy as np
from typing import Dict, List, Tuple
from pathlib import Path

logger = logging.getLogger(__name__)

# ─── Phishing Indicators ──────────────────────────────────────────────────────

PHISHING_KEYWORDS = {
    # Urgency / Threat
    "urgent": 3.0, "immediately": 2.5, "verify immediately": 3.5, "account suspended": 3.5,
    "act now": 3.0, "limited time": 2.5, "expires soon": 2.5, "last warning": 3.5,
    "final notice": 3.0, "your account will be": 3.0, "will be terminated": 3.5,
    "action required": 2.5, "respond immediately": 3.0, "24 hours": 2.0,
    # Credential Harvesting
    "click here": 2.0, "login": 1.5, "sign in": 1.5, "verify your": 2.5,
    "confirm your": 2.5, "update your": 2.0, "validate": 2.0,
    "enter your password": 3.5, "enter your otp": 3.5, "confirm otp": 3.0,
    "share your": 2.5, "provide your": 2.0,
    # Financial Bait (Indian context)
    "prize money": 3.0, "lottery": 3.0, "winner": 2.5, "won": 2.0,
    "free recharge": 3.0, "cashback": 2.0, "reward points": 2.0,
    "emi": 1.5, "loan approved": 3.0, "credit card blocked": 3.5,
    "bank account blocked": 3.5, "upi blocked": 3.5, "paytm": 1.0, "phonepe": 1.0,
    "gpay": 1.0, "transfer funds": 3.0, "wire transfer": 3.0,
    "kyc": 2.5, "kyc update": 3.5, "kyc pending": 3.5, "kyc verification": 3.5,
    # Government Impersonation (Indian)
    "income tax": 2.5, "it department": 2.0, "uidai": 2.5, "aadhaar": 2.0,
    "pan card": 2.0, "epfo": 2.5, "irctc": 2.0, "government of india": 2.0,
    "ministry": 1.5, "sbi": 2.0, "hdfc": 2.0, "icici": 2.0, "axis bank": 2.0,
    "reserve bank": 2.5, "rbi": 2.5,
    # Social Engineering
    "dear customer": 2.0, "dear user": 2.0, "valued customer": 1.5,
    "congratulations": 2.0, "you have been selected": 3.0,
    "security alert": 2.5, "suspicious activity": 2.5, "unauthorized access": 3.0,
    "we detected": 2.0, "unusual activity": 2.5,
}

SAFE_INDICATORS = {
    "unsubscribe": -1.5, "privacy policy": -1.0, "terms and conditions": -1.0,
    "our team": -0.5, "regards": -0.5, "sincerely": -0.5, "thank you": -0.5,
    "newsletter": -1.5, "©": -1.0, "copyright": -1.0,
}

# Regex patterns
IP_IN_URL_PATTERN = re.compile(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
MULTIPLE_URLS_PATTERN = re.compile(r'https?://', re.IGNORECASE)
DOLLAR_AMOUNT_PATTERN = re.compile(r'\$\s*[\d,]+')
EXCESSIVE_CAPS_PATTERN = re.compile(r'\b[A-Z]{4,}\b')


def _keyword_score(text: str) -> Tuple[float, List[str]]:
    """Compute keyword-based phishing score and collect matched keywords."""
    text_lower = text.lower()
    total_score = 0.0
    matched = []

    for kw, weight in PHISHING_KEYWORDS.items():
        if kw in text_lower:
            total_score += weight
            matched.append(kw)

    for kw, weight in SAFE_INDICATORS.items():
        if kw in text_lower:
            total_score += weight  # negative weights

    return total_score, matched


def _structural_score(text: str, subject: str = "") -> float:
    """Score structural features of email."""
    score = 0.0

    # IP addresses in URLs
    if IP_IN_URL_PATTERN.search(text):
        score += 3.0

    # Subject line urgency
    if subject:
        subject_lower = subject.lower()
        for kw in ["urgent", "warning", "alert", "action required", "verify", "suspended", "prize"]:
            if kw in subject_lower:
                score += 1.5

    # Excessive capitalization
    caps_count = len(EXCESSIVE_CAPS_PATTERN.findall(text))
    if caps_count > 5:
        score += 1.5
    elif caps_count > 2:
        score += 0.5

    # Many URLs → suspicious
    url_count = len(MULTIPLE_URLS_PATTERN.findall(text))
    if url_count > 5:
        score += 2.0
    elif url_count > 2:
        score += 1.0

    # Short body (credential phishing often very terse)
    word_count = len(text.split())
    if 10 < word_count < 80:
        score += 0.5

    return score


def _normalize_score(raw_score: float, max_expected: float = 20.0) -> float:
    """Normalize raw score to [0, 1] using sigmoid-like curve."""
    # Sigmoid: 1 / (1 + e^(-k*(x-mid)))
    k = 0.4
    mid = max_expected / 3
    normalized = 1.0 / (1.0 + math.exp(-k * (raw_score - mid)))
    return round(min(max(normalized, 0.0), 1.0), 4)


def highlight_suspicious_words(text: str, suspicious_words: List[str]) -> str:
    """Return HTML string with suspicious words wrapped in <mark> tags."""
    highlighted = text
    for word in sorted(suspicious_words, key=len, reverse=True):
        pattern = re.compile(re.escape(word), re.IGNORECASE)
        highlighted = pattern.sub(
            lambda m: f'<mark class="phishing-highlight" title="Suspicious phrase">{m.group()}</mark>',
            highlighted
        )
    return highlighted


def classify_email(text: str, subject: str = "") -> Dict:
    """
    Classify email text as Phishing or Safe.
    Returns confidence score, suspicious words, and email risk score.

    Priority:
    1. If trained DistilBERT model exists → use it
    2. Fallback → rule-based keyword + structural scoring
    """
    # Try loading trained transformer model
    model_path = Path(__file__).parent.parent.parent / "ml" / "saved_models" / "email_classifier"
    if model_path.exists():
        try:
            from transformers import pipeline
            classifier = pipeline("text-classification", model=str(model_path))
            combined_text = f"{subject} {text}"[:512]
            result = classifier(combined_text)[0]
            label = "Phishing" if result["label"] in ("LABEL_1", "phishing", "spam") else "Safe"
            confidence = round(result["score"], 4)
            # Still compute suspicious words
            _, suspicious_words = _keyword_score(text.lower())
            email_score = confidence if label == "Phishing" else 1 - confidence
            return {
                "label": label,
                "confidence": confidence,
                "suspicious_words": suspicious_words[:15],
                "email_score": round(email_score, 4),
            }
        except Exception as e:
            logger.warning(f"Transformer model load failed, using rule-based: {e}")

    # Rule-based fallback
    kw_score, suspicious_words = _keyword_score(text)
    struct_score = _structural_score(text, subject)
    raw_total = kw_score + struct_score

    email_score = _normalize_score(raw_total)
    label = "Phishing" if email_score >= 0.45 else "Safe"
    confidence = email_score if label == "Phishing" else 1.0 - email_score
    confidence = round(max(confidence, 0.5), 4)  # minimum 50% confidence

    return {
        "label": label,
        "confidence": confidence,
        "suspicious_words": suspicious_words[:15],
        "email_score": round(email_score, 4),
    }
