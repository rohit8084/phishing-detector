"""
FastAPI Backend - Main Application
AI-Powered Phishing Detection System for Indian Enterprises
"""

import uuid
import logging
import json
from datetime import datetime
from typing import List, Optional
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.models.schemas import (
    EmailScanRequest, EmailScanResponse,
    URLScanRequest, URLScanResponse,
    BatchURLScanRequest, DashboardStats, Alert,
)
from app.services.language_detector import detect_and_translate
from app.services.email_classifier import classify_email, highlight_suspicious_words
from app.services.url_analyzer import analyze_urls, extract_urls_from_text
from app.services.sender_analyzer import analyze_sender
from app.services.risk_scorer import compute_risk, generate_alert

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ─── FastAPI App ──────────────────────────────────────────────────────────────

app = FastAPI(
    title="AI-Powered Phishing Detection System",
    description=(
        "Real-time phishing detection for Indian enterprises. "
        "Analyzes emails, URLs, and sender domains using ML/NLP."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── In-Memory Scan Store (replace with MongoDB/PostgreSQL in production) ─────

scan_history: List[dict] = []
alert_history: List[dict] = []

MAX_HISTORY = 500  # Keep last 500 scans in memory


def _store_scan(scan_result: dict, subject: str, sender: str):
    """Store scan result in memory and generate alert if needed."""
    record = {
        "scan_id": scan_result["scan_id"],
        "timestamp": scan_result["timestamp"],
        "sender": sender,
        "subject": subject,
        "risk_level": scan_result["risk_score"]["risk_level"],
        "risk_score": scan_result["risk_score"]["risk_score"],
        "label": scan_result["email_classification"]["label"],
    }
    scan_history.append(record)
    if len(scan_history) > MAX_HISTORY:
        scan_history.pop(0)

    if scan_result["alert"]["generated"]:
        alert = {
            **record,
            "message": scan_result["alert"]["message"],
            "severity": scan_result["alert"]["severity"],
        }
        alert_history.append(alert)
        if len(alert_history) > 200:
            alert_history.pop(0)


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.get("/", tags=["Health"])
async def root():
    return {
        "service": "AI-Powered Phishing Detection System",
        "version": "1.0.0",
        "status": "running",
        "docs": "/docs",
    }


@app.get("/health", tags=["Health"])
async def health_check():
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}


@app.post("/scan/email", response_model=EmailScanResponse, tags=["Detection"])
async def scan_email(request: EmailScanRequest):
    """
    Scan an email for phishing indicators.

    Runs all detection modules:
    - Language detection & translation
    - NLP email classification
    - URL extraction & risk analysis
    - Sender/domain spoofing detection
    - Weighted risk scoring
    """
    scan_id = str(uuid.uuid4())[:8]
    timestamp = datetime.utcnow().isoformat() + "Z"

    body = request.body.strip()
    subject = request.subject or ""
    sender_email = request.sender or ""

    # 1. Language Detection & Translation
    lang_result = detect_and_translate(body)
    analysis_text = lang_result["analysis_text"]

    lang_analysis = {
        "detected_language": lang_result["detected_language"],
        "language_code": lang_result["language_code"],
        "translated_text": lang_result.get("translated_text"),
        "was_translated": lang_result["was_translated"],
    }

    # 2. Email Classification
    email_cls = classify_email(analysis_text, subject)

    # 3. URL Extraction & Analysis
    urls = extract_urls_from_text(body)
    url_results = analyze_urls(urls)

    # 4. Sender Analysis
    sender_result = analyze_sender(sender_email)

    # 5. Risk Scoring
    risk_result = compute_risk(
        email_score=email_cls["email_score"],
        url_results=url_results,
        sender_score=sender_result["risk_score"],
    )

    # 6. Alert Generation
    alert = generate_alert(risk_result, email_cls, url_results, sender_result)

    # 7. Highlight suspicious words in body
    highlighted_body = highlight_suspicious_words(body, email_cls["suspicious_words"])

    # 8. Summary
    risk_level = risk_result["risk_level"]
    label = email_cls["label"]
    n_urls = len(url_results)
    mal_urls = sum(1 for u in url_results if u["label"] in ("Malicious", "Suspicious"))

    summary = (
        f"Email classified as **{label}** with {risk_level} risk "
        f"(score: {risk_result['risk_score']:.2f}). "
        f"Found {n_urls} URL(s), {mal_urls} suspicious. "
        f"Sender domain {'spoofed' if sender_result['is_spoofed'] else 'appears legitimate'}."
    )

    response = {
        "scan_id": scan_id,
        "timestamp": timestamp,
        "language_analysis": lang_analysis,
        "email_classification": email_cls,
        "url_analysis": url_results,
        "sender_analysis": sender_result,
        "risk_score": risk_result,
        "alert": alert,
        "highlighted_body": highlighted_body,
        "summary": summary,
    }

    _store_scan(response, subject, sender_email)
    return response


@app.post("/scan/url", response_model=URLScanResponse, tags=["Detection"])
async def scan_url(request: URLScanRequest):
    """Analyze a single URL for phishing/malicious indicators."""
    from app.services.url_analyzer import analyze_url
    result = analyze_url(request.url)
    return {
        "url": request.url,
        "analysis": result,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


@app.post("/scan/urls/batch", tags=["Detection"])
async def scan_urls_batch(request: BatchURLScanRequest):
    """Analyze multiple URLs at once."""
    results = analyze_urls(request.urls)
    return {
        "total": len(results),
        "results": results,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


@app.post("/scan/email/upload", tags=["Detection"])
async def scan_email_upload(
    file: UploadFile = File(...),
    sender: Optional[str] = Form(default=""),
    subject: Optional[str] = Form(default=""),
):
    """Upload a .txt or .eml file and scan it for phishing."""
    content = await file.read()
    try:
        body = content.decode("utf-8")
    except UnicodeDecodeError:
        body = content.decode("latin-1")

    req = EmailScanRequest(body=body, sender=sender or "", subject=subject or "")
    return await scan_email(req)


@app.get("/dashboard/stats", response_model=DashboardStats, tags=["Dashboard"])
async def get_dashboard_stats():
    """Get aggregated scanning statistics for the dashboard."""
    total = len(scan_history)
    phishing = sum(1 for s in scan_history if s["label"] == "Phishing")
    safe = total - phishing
    high_risk = sum(1 for s in scan_history if s["risk_level"] in ("High", "Critical"))
    medium_risk = sum(1 for s in scan_history if s["risk_level"] == "Medium")
    low_risk = sum(1 for s in scan_history if s["risk_level"] == "Low")

    # Top suspicious sender domains
    from collections import Counter
    domains = [s["sender"].split("@")[-1] for s in scan_history if s["label"] == "Phishing" and "@" in s.get("sender","")]
    top_domains = [{"domain": d, "count": c} for d, c in Counter(domains).most_common(10)]

    # Recent risk scores (last 20)
    recent = [
        {"scan_id": s["scan_id"], "score": s["risk_score"],
         "level": s["risk_level"], "timestamp": s["timestamp"]}
        for s in scan_history[-20:]
    ]

    return {
        "total_scanned": total,
        "phishing_detected": phishing,
        "safe_emails": safe,
        "high_risk_count": high_risk,
        "medium_risk_count": medium_risk,
        "low_risk_count": low_risk,
        "common_domains": top_domains,
        "recent_scores": recent,
        "alerts_today": len(alert_history),
    }


@app.get("/dashboard/alerts", tags=["Dashboard"])
async def get_alerts(limit: int = 50):
    """Get recent alerts (most recent first)."""
    return {
        "total": len(alert_history),
        "alerts": list(reversed(alert_history[-limit:])),
    }


@app.delete("/dashboard/reset", tags=["Dashboard"])
async def reset_stats():
    """Reset all scan history (useful for demos)."""
    scan_history.clear()
    alert_history.clear()
    return {"message": "Scan history cleared."}
