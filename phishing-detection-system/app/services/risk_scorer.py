"""
Risk Scoring Engine
Combines scores from all modules using a weighted formula and produces
a final risk level with alert information.
"""

from typing import Dict, List, Optional


# ─── Weights & Thresholds ────────────────────────────────────────────────────

WEIGHTS = {
    "email":  0.50,
    "url":    0.30,
    "sender": 0.20,
}

THRESHOLDS = {
    "low":    0.35,
    "medium": 0.60,
    "high":   0.80,
}

RISK_COLORS = {
    "Low":      "#22c55e",   # green
    "Medium":   "#f59e0b",   # amber
    "High":     "#ef4444",   # red
    "Critical": "#7c3aed",   # purple
}

ALERT_ACTIONS = {
    "None":     "No action required. Email appears safe.",
    "Low":      "Review the email carefully before clicking any links.",
    "Medium":   "Exercise caution. Verify the sender before responding or clicking.",
    "High":     "Do NOT click any links. Report to your IT security team immediately.",
    "Critical": "QUARANTINE immediately. Highly likely phishing. Report & block sender.",
}


def compute_url_aggregate_score(url_results: List[Dict]) -> float:
    """Aggregate URL risk scores: worst-case weighted average."""
    if not url_results:
        return 0.0
    scores = [u.get("risk_score", 0.0) for u in url_results]
    if not scores:
        return 0.0
    # Weight the max score more heavily (worst-case orientation)
    max_score = max(scores)
    avg_score = sum(scores) / len(scores)
    return round(0.6 * max_score + 0.4 * avg_score, 4)


def compute_risk(
    email_score: float,
    url_results: List[Dict],
    sender_score: float,
) -> Dict:
    """
    Compute final weighted risk score.
    Formula: Risk = 0.5×email_score + 0.3×url_score + 0.2×sender_score
    """
    url_score = compute_url_aggregate_score(url_results)

    raw_risk = (
        WEIGHTS["email"]  * email_score +
        WEIGHTS["url"]    * url_score +
        WEIGHTS["sender"] * sender_score
    )
    risk_score = round(min(max(raw_risk, 0.0), 1.0), 4)

    # Determine risk level
    if risk_score >= THRESHOLDS["high"]:
        risk_level = "Critical"
    elif risk_score >= THRESHOLDS["medium"]:
        risk_level = "High"
    elif risk_score >= THRESHOLDS["low"]:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    color = RISK_COLORS.get(risk_level, "#22c55e")

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "email_score": round(email_score, 4),
        "url_score": round(url_score, 4),
        "sender_score": round(sender_score, 4),
        "threat_level_color": color,
    }


def generate_alert(risk_result: Dict, email_classification: Dict,
                   url_results: List[Dict], sender_result: Dict) -> Dict:
    """Generate alert information based on risk result."""
    risk_level = risk_result["risk_level"]
    risk_score = risk_result["risk_score"]
    generated = risk_level in ("Medium", "High", "Critical")

    # Build alert message
    parts = []
    if email_classification.get("label") == "Phishing":
        conf = email_classification.get("confidence", 0)
        parts.append(f"Email content classified as phishing ({conf:.0%} confidence)")

    malicious_urls = [u for u in url_results if u.get("label") in ("Malicious", "Suspicious")]
    if malicious_urls:
        parts.append(f"{len(malicious_urls)} suspicious/malicious URL(s) detected")

    if sender_result.get("is_spoofed"):
        target = sender_result.get("spoof_target", "a legitimate organization")
        parts.append(f"Sender domain spoofing detected (targeting {target})")

    message = " | ".join(parts) if parts else f"Risk score: {risk_score:.2f} ({risk_level})"

    # Severity mapping
    severity_map = {"Low": "Low", "Medium": "Medium", "High": "High", "Critical": "Critical"}
    severity = severity_map.get(risk_level, "None") if generated else "None"

    return {
        "generated": generated,
        "severity": severity,
        "message": message or "No specific threat indicators identified.",
        "recommended_action": ALERT_ACTIONS.get(severity, ALERT_ACTIONS["None"]),
    }
