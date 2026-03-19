# PhishGuard AI — Changelog

All notable changes to this project will be documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [1.0.0] — 2026-03-19

### Added
- **Email Phishing Classifier** — NLP-based (rule-based + DistilBERT upgrade path)
- **URL Risk Analyzer** — 18-feature Random Forest classifier
- **Domain Spoofing Detector** — Levenshtein + Jaccard against 34 Indian domains
- **Language Detection** — auto-detect Hindi, Telugu, Tamil, Bengali, Malayalam, Kannada
- **Risk Scoring Engine** — weighted formula: 50% Email + 30% URL + 20% Sender
- **FastAPI Backend** — 8 REST endpoints with Pydantic validation
- **Streamlit Dashboard** — 4 pages: Scanner, Dashboard, Alerts, Model Metrics
- **Static Website** — dark-themed HTML/CSS/JS with live scanner
- **ML Training Scripts** — dataset preprocessing, DistilBERT and TF-IDF training, evaluation
- **CLI Demo** — `python demo/demo_run.py` — scans 6 sample emails
- **Sample Data** — English/Hindi/Telugu phishing emails + 25 labeled URLs
- **GitHub Actions CI** — lint + smoke tests on Python 3.9/3.10/3.11

### Languages Supported
- English, Hindi (Devanagari), Telugu, Tamil, Bengali, Malayalam, Kannada

### Indian Domains Protected
- Banking: SBI, HDFC, ICICI, Axis, Kotak, PNB, Yes Bank
- Payments: Paytm, PhonePe, Google Pay, BHIM UPI
- Government: UIDAI, Income Tax, EPFO, IRCTC, RBI

---
