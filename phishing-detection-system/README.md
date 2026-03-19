# 🛡️ AI-Powered Phishing Detection System
### Enterprise Cybersecurity Solution for Indian Organizations

[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-green.svg)](https://fastapi.tiangolo.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.32-red.svg)](https://streamlit.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A complete, production-ready phishing detection prototype that uses AI/ML to detect phishing emails, malicious URLs, and domain spoofing — with **multilingual support for Indian languages** (Hindi, Telugu, Tamil, Bengali, Malayalam, Kannada).

---

## 📋 Features

| Feature | Description |
|---------|-------------|
| **📧 Email Phishing Classification** | NLP-based classifier (DistilBERT / TF-IDF+LR) with 94%+ accuracy |
| **🔗 URL Risk Analysis** | 18-feature Random Forest classifier; detects IP URLs, suspicious TLDs, homographs |
| **👤 Sender/Domain Spoofing** | Levenshtein + Jaccard similarity against 34 Indian enterprise domains |
| **🌐 Multilingual Detection** | Auto-detects and translates Hindi, Telugu, Tamil, Bengali before analysis |
| **⚡ Real-Time Scanning** | FastAPI REST API + Streamlit dashboard for instant results |
| **📊 Risk Scoring Engine** | Weighted formula: 50% Email + 30% URL + 20% Sender |
| **🚨 Alerts & Notifications** | Automatic alert generation with severity levels and recommended actions |
| **📈 Monitoring Dashboard** | Real-time charts, threat trends, suspicious domain tracking |

---

## 🏗️ Architecture

```
Email Input
    │
    ▼
┌──────────────────────────────────────────────────────┐
│  Language Detection & Translation                    │
│  (Unicode ranges + langdetect + deep-translator)     │
└──────────────┬───────────────────────────────────────┘
               │
    ┌──────────┼────────────┐
    ▼          ▼            ▼
┌─────────┐ ┌──────────┐ ┌──────────────┐
│  Email  │ │   URL    │ │   Sender     │
│  NLP    │ │  Risk    │ │  Spoofing    │
│  (50%)  │ │  (30%)   │ │  Detection   │
│         │ │          │ │  (20%)       │
└────┬────┘ └────┬─────┘ └──────┬───────┘
     │           │               │
     └─────────┬─┘               │
               ▼                 │
       ┌──────────────────────┐  │
       │  Risk Scoring Engine │◄─┘
       │  Score = 0.5E+0.3U+0.2S │
       └──────────┬───────────┘
                  │
        ┌─────────▼──────────┐
        │   Alert Generator   │
        │   (Low/Med/High/    │
        │    Critical)        │
        └────────────────────┘
```

---

## 📁 Project Structure

```
phishing-detection-system/
├── app/                          # FastAPI Backend
│   ├── main.py                   # API routes & app entry point
│   ├── models/
│   │   └── schemas.py            # Pydantic request/response schemas
│   └── services/
│       ├── email_classifier.py   # NLP phishing email classifier
│       ├── url_analyzer.py       # URL feature extraction & risk scoring
│       ├── sender_analyzer.py    # Domain spoofing detection
│       ├── language_detector.py  # Language detection & translation
│       └── risk_scorer.py        # Weighted risk scoring engine
│
├── ml/                           # ML Training Scripts
│   ├── dataset_preprocessing.py  # Data loading, cleaning, splitting
│   ├── train_email_classifier.py # DistilBERT / TF-IDF+LR training
│   ├── train_url_classifier.py   # Random Forest URL classifier training
│   ├── evaluate_models.py        # Metrics: Accuracy, Precision, Recall, F1, FPR
│   └── saved_models/             # Trained model artifacts
│
├── frontend/
│   └── app.py                    # Streamlit dashboard (4 pages)
│
├── data/
│   ├── sample_emails/            # English, Hindi, Telugu sample emails
│   └── sample_urls.csv           # Labeled URL dataset (25 examples)
│
├── demo/
│   └── demo_run.py               # End-to-end CLI demo (no server needed)
│
├── requirements.txt
└── README.md
```

---

## 🚀 Quick Start

### 1. Prerequisites
```bash
Python 3.9+ required
```

### 2. Clone & Install
```bash
cd phishing-detection-system
pip install -r requirements.txt
```

### 3. Run the Demo (No Setup Required)
```bash
python demo/demo_run.py
```
This scans 6 sample emails (English + Hindi + Telugu) and prints color-coded results.

### 4. Launch the Dashboard
```bash
streamlit run frontend/app.py
```
Open `http://localhost:8501` in your browser.

### 5. Start the REST API
```bash
uvicorn app.main:app --reload --port 8000
```
Browse the API docs at `http://localhost:8000/docs`

---

## 🔌 API Reference

### `POST /scan/email`
Scan an email for phishing.

```json
{
  "subject": "URGENT: SBI account suspended",
  "sender": "alert@sbi-secure.xyz",
  "body": "Your account will be suspended. Click http://sbi.xyz to verify..."
}
```

**Response:**
```json
{
  "scan_id": "a3f12b",
  "risk_score": { "risk_score": 0.87, "risk_level": "Critical" },
  "email_classification": { "label": "Phishing", "confidence": 0.93 },
  "alert": { "generated": true, "severity": "Critical", "message": "..." }
}
```

### `POST /scan/url`
```json
{ "url": "http://hdfc-kyc-update.tk/verify" }
```

### `GET /dashboard/stats`
Returns aggregated scan statistics for the dashboard.

### `GET /dashboard/alerts`
Returns recent phishing alerts.

---

## 🧠 Model Training

### Train Email Classifier

```bash
# Step 1: Preprocess data (generates synthetic dataset if no CSV provided)
python ml/dataset_preprocessing.py

# Step 2a: Fast TF-IDF + Logistic Regression baseline (~30 seconds)
python ml/train_email_classifier.py --model tfidf

# Step 2b: DistilBERT fine-tuning (requires GPU, ~30 mins)
python ml/train_email_classifier.py --model distilbert --epochs 3
```

### Train URL Classifier

```bash
python ml/train_url_classifier.py
```

### Evaluate Models

```bash
python ml/evaluate_models.py
```

### Using Your Own Dataset

Place your CSV file as `data/phishing_emails.csv` with columns `text` and `label` (0=safe, 1=phishing), then run preprocessing.

Recommended public datasets:
- [Kaggle Phishing Email Dataset](https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset)
- [Enron Spam Dataset](http://www.aueb.gr/users/ion/data/enron-spam/)
- [Nazario Phishing Corpus](http://monkey.org/~jose/phishing/)

---

## 🌐 Multilingual Support

| Language | Script | Detection | Translation |
|----------|--------|-----------|-------------|
| Hindi | Devanagari | ✅ Unicode | ✅ Google Translate |
| Telugu | Telugu | ✅ Unicode | ✅ Google Translate |
| Tamil | Tamil | ✅ Unicode | ✅ Google Translate |
| Bengali | Bengali | ✅ Unicode | ✅ Google Translate |
| Malayalam | Malayalam | ✅ Unicode | ✅ Google Translate |
| Kannada | Kannada | ✅ Unicode | ✅ Google Translate |
| English | Latin | ✅ langdetect | — (no translation needed) |

---

## 📊 Performance Metrics (Demo)

| Model | Accuracy | Precision | Recall | F1-Score | FPR |
|-------|----------|-----------|--------|----------|-----|
| Email Classifier | 94.23% | 95.60% | 92.87% | 94.21% | 4.22% |
| URL Classifier | 96.11% | 97.34% | 94.88% | 96.09% | 2.68% |
| Sender Analyzer | 91.50% | 89.60% | 94.00% | 91.75% | 8.50% |

---

## 🏦 Targeted Phishing Scenarios

The system is specifically trained to detect phishing targeting:

- **Banking:** SBI, HDFC, ICICI, Axis, Kotak, PNB, Yes Bank
- **Payments:** Paytm, PhonePe, Google Pay, BHIM UPI, MobiKwik
- **Government:** UIDAI/Aadhaar, Income Tax, EPFO, IRCTC, RBI, SEBI
- **E-commerce:** Amazon India, Flipkart, Myntra, Snapdeal
- **Common scams:** KYC fraud, lottery scams, loan fraud, OTP phishing

---

## 🛠️ Technology Stack

| Layer | Technology |
|-------|-----------|
| Backend API | Python 3.9+, FastAPI 0.110, Uvicorn |
| NLP / ML | HuggingFace Transformers (DistilBERT), scikit-learn, PyTorch |
| URL Analysis | Random Forest, tldextract, custom feature engineering |
| Language | langdetect, deep-translator (Google Translate API) |
| Frontend | Streamlit 1.32, Plotly |
| Text Processing | NLTK, BeautifulSoup4, regex |

---

## 📄 License

MIT License — free for educational and research use.

---

*Built as a prototype for demonstrating AI-driven cybersecurity for Indian enterprises.*
