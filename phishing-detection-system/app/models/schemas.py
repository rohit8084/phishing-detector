"""
Pydantic schemas for the Phishing Detection API.
"""

from pydantic import BaseModel, EmailStr
from typing import Optional, List

# ─── Request Schemas ────────────────────────────────────────────────────────

class EmailScanRequest(BaseModel):
    subject: Optional[str] = ""
    sender: Optional[str] = ""
    body: str
    raw_email: Optional[str] = None  # Full raw email for advanced parsing

class URLScanRequest(BaseModel):
    url: str

class BatchURLScanRequest(BaseModel):
    urls: List[str]

# ─── Response Schemas ────────────────────────────────────────────────────────

class URLAnalysisResult(BaseModel):
    url: str
    risk_score: float
    label: str           # "Safe" | "Suspicious" | "Malicious"
    features: dict
    reasons: List[str]

class SenderAnalysisResult(BaseModel):
    sender: str
    domain: str
    is_spoofed: bool
    spoof_target: Optional[str]
    domain_similarity_score: float
    risk_score: float
    reasons: List[str]

class LanguageAnalysisResult(BaseModel):
    detected_language: str
    language_code: str
    translated_text: Optional[str]
    was_translated: bool

class EmailClassificationResult(BaseModel):
    label: str           # "Phishing" | "Safe"
    confidence: float
    suspicious_words: List[str]
    email_score: float

class RiskScoreResult(BaseModel):
    risk_score: float
    risk_level: str      # "Low" | "Medium" | "High"
    email_score: float
    url_score: float
    sender_score: float
    threat_level_color: str  # "green" | "orange" | "red"

class AlertInfo(BaseModel):
    generated: bool
    severity: str        # "None" | "Low" | "Medium" | "High" | "Critical"
    message: str
    recommended_action: str

class EmailScanResponse(BaseModel):
    scan_id: str
    timestamp: str
    language_analysis: LanguageAnalysisResult
    email_classification: EmailClassificationResult
    url_analysis: List[URLAnalysisResult]
    sender_analysis: SenderAnalysisResult
    risk_score: RiskScoreResult
    alert: AlertInfo
    highlighted_body: str       # HTML with suspicious words highlighted
    summary: str

class URLScanResponse(BaseModel):
    url: str
    analysis: URLAnalysisResult
    timestamp: str

class DashboardStats(BaseModel):
    total_scanned: int
    phishing_detected: int
    safe_emails: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    common_domains: List[dict]
    recent_scores: List[dict]
    alerts_today: int

class Alert(BaseModel):
    scan_id: str
    timestamp: str
    sender: str
    subject: str
    risk_level: str
    risk_score: float
    message: str
