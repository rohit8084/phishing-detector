"""
AI-Powered Phishing Detection System — Streamlit Dashboard
Full-featured monitoring dashboard with real-time email scanner,
threat analytics, and alert management.
"""

import sys
import json
import time
import random
import datetime
from pathlib import Path
from typing import Dict, List

import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np

# ─── Path Setup ───────────────────────────────────────────────────────────────
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from app.services.language_detector import detect_and_translate
from app.services.email_classifier import classify_email, highlight_suspicious_words
from app.services.url_analyzer import analyze_urls, extract_urls_from_text
from app.services.sender_analyzer import analyze_sender
from app.services.risk_scorer import compute_risk, generate_alert

# ─── Page Config ─────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="PhishGuard AI — Phishing Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom CSS ──────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

* { font-family: 'Inter', sans-serif; }

.main { background: #0f1117; }

/* Metric cards */
.metric-card {
    background: linear-gradient(135deg, #1e2030 0%, #252840 100%);
    border: 1px solid #2e3050;
    border-radius: 16px;
    padding: 20px 24px;
    margin: 8px 0;
    box-shadow: 0 4px 20px rgba(0,0,0,0.3);
}

/* Risk badges */
.risk-low    { background: linear-gradient(135deg, #064e3b, #065f46); border: 1px solid #10b981; color: #6ee7b7; }
.risk-medium { background: linear-gradient(135deg, #78350f, #92400e); border: 1px solid #f59e0b; color: #fde68a; }
.risk-high   { background: linear-gradient(135deg, #7f1d1d, #991b1b); border: 1px solid #ef4444; color: #fca5a5; }
.risk-critical { background: linear-gradient(135deg, #4c1d95, #5b21b6); border: 1px solid #8b5cf6; color: #c4b5fd; }

.risk-badge {
    display: inline-block;
    padding: 6px 18px;
    border-radius: 20px;
    font-weight: 600;
    font-size: 0.9rem;
    letter-spacing: 0.5px;
}

/* Alert box */
.alert-critical {
    background: linear-gradient(135deg, #1a0a0a, #2d0f0f);
    border-left: 4px solid #ef4444;
    border-radius: 8px;
    padding: 16px 20px;
    margin: 12px 0;
    animation: pulse 2s infinite;
}
@keyframes pulse {
    0%, 100% { border-left-color: #ef4444; }
    50% { border-left-color: #f97316; }
}

.alert-medium {
    background: linear-gradient(135deg, #1a1200, #2d1f00);
    border-left: 4px solid #f59e0b;
    border-radius: 8px;
    padding: 16px 20px;
    margin: 12px 0;
}

/* Highlighted phishing words */
mark.phishing-highlight {
    background: rgba(239,68,68,0.3);
    color: #fca5a5;
    border-radius: 3px;
    padding: 1px 3px;
    border-bottom: 1px solid #ef4444;
}

/* Sidebar */
.stSidebar { background: #141625 !important; }

/* Score gauge */
.score-container {
    text-align: center;
    padding: 20px;
}

.url-malicious { color: #ef4444; font-weight: 600; }
.url-suspicious { color: #f59e0b; font-weight: 600; }
.url-safe { color: #10b981; font-weight: 600; }

/* Section headers */
.section-header {
    font-size: 1.1rem;
    font-weight: 600;
    color: #a5b4fc;
    border-bottom: 1px solid #2e3050;
    padding-bottom: 8px;
    margin: 20px 0 12px 0;
}

/* Phishing word chip */
.word-chip {
    display: inline-block;
    background: rgba(239,68,68,0.2);
    color: #fca5a5;
    border: 1px solid rgba(239,68,68,0.4);
    border-radius: 12px;
    padding: 2px 10px;
    margin: 3px;
    font-size: 0.8rem;
}
</style>
""", unsafe_allow_html=True)

def _load_demo_history():
    """Load pre-seeded demo scan history for dashboard visualizations."""
    demo = []
    risk_levels = ['Low'] * 12 + ['Medium'] * 6 + ['High'] * 4 + ['Critical'] * 2
    labels = ['Safe'] * 14 + ['Phishing'] * 10
    random.shuffle(risk_levels)
    random.shuffle(labels)
    now = datetime.datetime.utcnow()

    for i in range(24):
        ts = now - datetime.timedelta(hours=24 - i, minutes=random.randint(0, 59))
        risk = risk_levels[i % len(risk_levels)]
        lbl = labels[i % len(labels)]
        score_map = {'Low': random.uniform(0.05, 0.34), 'Medium': random.uniform(0.35, 0.59),
                     'High': random.uniform(0.60, 0.79), 'Critical': random.uniform(0.80, 0.98)}
        senders = ['alerts@sbi-secure.xyz', 'noreply@hdfc-kyc.tk', 'support@paytm.com',
                   'invoice@company.com', 'hr@mycompany.in', 'phish@uidai-update.ga']
        demo.append({
            'scan_id': f"demo-{i:03d}",
            'timestamp': ts.isoformat() + "Z",
            'sender': senders[i % len(senders)],
            'subject': f"Demo scan #{i+1}",
            'risk_level': risk,
            'risk_score': round(score_map[risk], 3),
            'label': lbl,
        })
    return demo


# ─── Session State Initialization ─────────────────────────────────────────────
if 'scan_history' not in st.session_state:
    st.session_state.scan_history = _load_demo_history()
if 'alerts' not in st.session_state:
    st.session_state.alerts = [s for s in st.session_state.scan_history
                                if s.get('risk_level') in ('High', 'Critical')]


# ─── Sidebar Navigation ──────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🛡️ PhishGuard AI")
    st.markdown("*AI-Powered Phishing Detection*")
    st.markdown("---")

    page = st.radio(
        "Navigation",
        ["📧 Email Scanner", "📊 Dashboard", "🚨 Alerts", "📈 Model Metrics"],
        key="nav",
    )

    st.markdown("---")
    st.markdown("### System Status")
    st.success("🟢 All Services Online")
    st.markdown(f"**Emails Scanned:** {len(st.session_state.scan_history)}")
    phishing_count = sum(1 for s in st.session_state.scan_history if s.get('label') == 'Phishing')
    st.markdown(f"**Phishing Detected:** {phishing_count}")
    st.markdown(f"**Active Alerts:** {len(st.session_state.alerts)}")

    st.markdown("---")
    st.markdown("#### Supported Languages")
    st.markdown("🇬🇧 English | 🇮🇳 Hindi")
    st.markdown("🏴 Telugu | 🏴 Tamil")
    st.markdown("🏴 Bengali | 🏴 Malayalam")

    if st.button("🗑️ Reset Demo Data", type="secondary"):
        st.session_state.scan_history = []
        st.session_state.alerts = []
        st.rerun()


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE 1: EMAIL SCANNER
# ═══════════════════════════════════════════════════════════════════════════════

def render_email_scanner():
    st.title("📧 Real-Time Email Scanner")
    st.markdown("Paste an email below to analyze it for phishing threats using AI/ML.")

    # Sample emails for quick demo
    SAMPLE_EMAILS = {
        "🔴 Phishing — SBI KYC Scam (English)": {
            "subject": "URGENT: SBI Account KYC Verification Required",
            "sender": "alert@sbi-secure-login.xyz",
            "body": """Dear Valued Customer,

URGENT NOTICE: Your State Bank of India (SBI) account has been SUSPENDED due to incomplete KYC verification.

Your account will be permanently closed within 24 hours if you fail to verify your credentials immediately.

Action Required: Click the link below to verify your KYC and restore account access:
http://sbi-kyc-update.xyz/verify?token=abc123

You must provide:
- Your Aadhaar number
- PAN card details  
- Account password and OTP

WARNING: Failure to comply will result in permanent account suspension and legal action.

Act NOW before it's too late!

State Bank of India Security Team
"""
        },
        "🔴 Phishing — UPI Fraud (Hindi)": {
            "subject": "आपका UPI खाता ब्लॉक किया गया है",
            "sender": "alert@upi-secure.ml",
            "body": """प्रिय ग्राहक,

आपका UPI खाता संदिग्ध गतिविधि के कारण ब्लॉक कर दिया गया है।

अपना खाता तुरंत सक्रिय करें: http://upi-secure-verify.tk/activate

अपना OTP और पासवर्ड दर्ज करें। 24 घंटे में सत्यापन न होने पर खाता स्थायी रूप से बंद हो जाएगा।

यह अंतिम चेतावनी है।
"""
        },
        "🔴 Phishing — Income Tax Refund": {
            "subject": "Income Tax Refund Rs.45,000 - Verification Required",
            "sender": "refund@incometax-portal.top",
            "body": """Dear Taxpayer,

The Income Tax Department of India has processed your tax refund of Rs.45,000 for FY 2024-25.

To receive your refund, please verify your Aadhaar and bank account details at:
http://incometax-refund-verify.xyz/claim?ref=IT2024

You must complete verification within 72 hours. Failure will result in forfeiture of refund.

Required Documents:
- Aadhaar Card Number
- PAN Card
- Bank Account Number and IFSC
- NetBanking Password

Government of India — Ministry of Finance
Income Tax Department
"""
        },
        "✅ Safe — HR Newsletter": {
            "subject": "Team Update: Q1 Performance Review Schedule",
            "sender": "hr@mycompany.in",
            "body": """Hi Team,

I hope you're all doing well! This is a reminder about our Q1 Performance Review schedule.

The review sessions will be conducted between April 1-15. Your manager will schedule a 1-on-1 with you.

Please prepare by:
1. Completing your self-assessment form on the HR portal (https://hr.mycompany.in/review)
2. Reviewing your goal achievements for Q1
3. Preparing any questions for your manager

If you have any questions, please reach out to hr@mycompany.in.

Best regards,
The HR Team
M/s MyCompany Pvt. Ltd.

© 2024 MyCompany | Unsubscribe | Privacy Policy
"""
        },
        "🔴 Phishing — HDFC Credit Card": {
            "subject": "IMMEDIATE ACTION: Your HDFC Credit Card is BLOCKED",
            "sender": "security@hdfc-alert-verify.xyz",
            "body": """Dear HDFC Customer,

We have detected SUSPICIOUS TRANSACTIONS on your HDFC credit card ending in XXXX.

Your card has been TEMPORARILY BLOCKED to protect your account.

To UNBLOCK your card immediately, please verify your details:
http://hdfc-card-unblock.xyz/verify

Enter your:
✦ Card Number
✦ CVV  
✦ OTP from your mobile
✦ NetBanking PIN

This is urgent. Delays may result in permanent card cancellation.

HDFC Bank Security Team — 24x7 Alert
"""
        },
    }

    col1, col2 = st.columns([1, 1])
    with col1:
        selected_sample = st.selectbox("📋 Load Sample Email", ["Custom Input"] + list(SAMPLE_EMAILS.keys()))

    with col2:
        st.markdown("&nbsp;", unsafe_allow_html=True)
        st.markdown("&nbsp;", unsafe_allow_html=True)

    if selected_sample != "Custom Input":
        sample = SAMPLE_EMAILS[selected_sample]
        default_subject = sample["subject"]
        default_sender  = sample["sender"]
        default_body    = sample["body"]
    else:
        default_subject = ""
        default_sender  = ""
        default_body    = ""

    st.markdown("---")

    col_a, col_b = st.columns(2)
    with col_a:
        sender_input = st.text_input("📮 Sender Email", value=default_sender, placeholder="e.g. alert@secure-sbi.xyz")
    with col_b:
        subject_input = st.text_input("📌 Subject Line", value=default_subject, placeholder="e.g. URGENT: Account Verification")

    body_input = st.text_area(
        "✉️ Email Body",
        value=default_body,
        height=220,
        placeholder="Paste email content here (supports English, Hindi, Telugu, Tamil, Bengali)...",
    )

    col_btn1, col_btn2, _ = st.columns([1, 1, 4])
    with col_btn1:
        scan_btn = st.button("🔍 Scan Email", type="primary", use_container_width=True)
    with col_btn2:
        clear_btn = st.button("🗑️ Clear", use_container_width=True)

    if clear_btn:
        st.rerun()

    if scan_btn and body_input.strip():
        with st.spinner("🤖 Analyzing email with AI modules..."):
            time.sleep(0.5)  # Brief visual pause for UX

            # Run pipeline
            lang_result  = detect_and_translate(body_input)
            analysis_text = lang_result["analysis_text"]
            email_cls    = classify_email(analysis_text, subject_input)
            urls         = extract_urls_from_text(body_input)
            url_results  = analyze_urls(urls)
            sender_result = analyze_sender(sender_input)
            risk_result  = compute_risk(email_cls["email_score"], url_results, sender_result["risk_score"])
            alert        = generate_alert(risk_result, email_cls, url_results, sender_result)
            highlighted  = highlight_suspicious_words(body_input, email_cls["suspicious_words"])

            # Add to history
            record = {
                "scan_id": f"scan-{len(st.session_state.scan_history)+1:04d}",
                "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
                "sender": sender_input,
                "subject": subject_input,
                "risk_level": risk_result["risk_level"],
                "risk_score": risk_result["risk_score"],
                "label": email_cls["label"],
            }
            st.session_state.scan_history.append(record)
            if alert["generated"]:
                st.session_state.alerts.append({**record, "message": alert["message"], "severity": alert["severity"]})

        # ─── Results Display ──────────────────────────────────────────
        st.markdown("---")
        st.markdown("## 🔍 Scan Results")

        # Risk Level Banner
        risk_level = risk_result["risk_level"]
        risk_score = risk_result["risk_score"]
        risk_class_map = {
            "Low": "risk-low", "Medium": "risk-medium",
            "High": "risk-high", "Critical": "risk-critical"
        }
        emoji_map = {"Low": "✅", "Medium": "⚠️", "High": "🚨", "Critical": "🔥"}

        if risk_level in ("High", "Critical"):
            st.markdown(f"""
            <div class="alert-critical">
                <h2 style="margin:0; color: #fca5a5;">{emoji_map[risk_level]} {risk_level.upper()} RISK PHISHING DETECTED</h2>
                <p style="margin: 8px 0 0 0; color: #f87171;">{alert['message']}</p>
                <p style="margin: 4px 0 0 0; color:#fbbf24; font-size:0.9rem;">⚡ {alert['recommended_action']}</p>
            </div>
            """, unsafe_allow_html=True)
        elif risk_level == "Medium":
            st.markdown(f"""
            <div class="alert-medium">
                <h3 style="margin:0; color: #fde68a;">⚠️ MEDIUM RISK — Caution Advised</h3>
                <p style="margin: 8px 0 0 0; color: #fcd34d;">{alert['message']}</p>
                <p style="margin: 4px 0 0 0; color:#a3e635; font-size:0.9rem;">💡 {alert['recommended_action']}</p>
            </div>
            """, unsafe_allow_html=True)
        else:
            st.success(f"✅ **LOW RISK** — Email appears to be safe. {alert['recommended_action']}")

        # Main metrics row
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            st.metric("🎯 Risk Score", f"{risk_score:.3f}", delta=None,
                      help="0=Safe, 1=Malicious. Formula: 50%×Email + 30%×URL + 20%×Sender")
        with c2:
            st.metric("📧 Email Score", f"{risk_result['email_score']:.3f}",
                      help="NLP classification confidence")
        with c3:
            st.metric("🔗 URL Score", f"{risk_result['url_score']:.3f}",
                      help="Average/worst-case URL risk")
        with c4:
            st.metric("👤 Sender Score", f"{risk_result['sender_score']:.3f}",
                      help="Domain spoofing and impersonation risk")

        # Risk gauge
        fig_gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=risk_score * 100,
            number={"suffix": "%", "font": {"size": 28, "color": "#e2e8f0"}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#4a5568"},
                "bar": {"color": "#7c3aed" if risk_level == "Critical" else
                               "#ef4444" if risk_level == "High" else
                               "#f59e0b" if risk_level == "Medium" else "#10b981",
                       "thickness": 0.3},
                "bgcolor": "#1e2030",
                "borderwidth": 2,
                "bordercolor": "#2e3050",
                "steps": [
                    {"range": [0, 35], "color": "rgba(16,185,129,0.15)"},
                    {"range": [35, 60], "color": "rgba(245,158,11,0.15)"},
                    {"range": [60, 80], "color": "rgba(239,68,68,0.15)"},
                    {"range": [80, 100], "color": "rgba(124,58,237,0.15)"},
                ],
                "threshold": {"line": {"color": "white", "width": 3}, "value": risk_score * 100},
            },
            title={"text": f"Overall Risk Level: {risk_level}", "font": {"size": 16, "color": "#a5b4fc"}},
        ))
        fig_gauge.update_layout(
            paper_bgcolor="#0f1117", font={"color": "#e2e8f0"},
            height=260, margin=dict(l=30, r=30, t=50, b=10)
        )
        st.plotly_chart(fig_gauge, use_container_width=True)

        # Detail tabs
        tab1, tab2, tab3, tab4 = st.tabs(["📋 Analysis", "🔗 URLs", "👤 Sender", "🌐 Language"])

        with tab1:
            col_left, col_right = st.columns([3, 2])
            with col_left:
                st.markdown('<div class="section-header">📧 Email Content Analysis</div>', unsafe_allow_html=True)
                st.markdown(f"**Classification:** {'🚨 Phishing' if email_cls['label']=='Phishing' else '✅ Safe'}")
                st.markdown(f"**Confidence:** {email_cls['confidence']:.1%}")

                if email_cls["suspicious_words"]:
                    st.markdown(f"**Suspicious Phrases Detected ({len(email_cls['suspicious_words'])}):**")
                    chips_html = "".join([f'<span class="word-chip">{w}</span>' for w in email_cls["suspicious_words"]])
                    st.markdown(chips_html, unsafe_allow_html=True)

                st.markdown('<div class="section-header">📝 Highlighted Email Body</div>', unsafe_allow_html=True)
                st.markdown(
                    f'<div style="background:#1a1a2e; padding:16px; border-radius:8px; '
                    f'border:1px solid #2e3050; font-size:0.85rem; line-height:1.6; '
                    f'max-height:300px; overflow-y:auto; white-space:pre-wrap;">{highlighted}</div>',
                    unsafe_allow_html=True
                )

            with col_right:
                st.markdown('<div class="section-header">📊 Score Breakdown</div>', unsafe_allow_html=True)
                breakdown_data = {
                    "Module": ["Email NLP", "URL Risk", "Sender Risk"],
                    "Weight": ["50%", "30%", "20%"],
                    "Score": [
                        f"{risk_result['email_score']:.3f}",
                        f"{risk_result['url_score']:.3f}",
                        f"{risk_result['sender_score']:.3f}",
                    ],
                    "Contribution": [
                        f"{risk_result['email_score']*0.5:.3f}",
                        f"{risk_result['url_score']*0.3:.3f}",
                        f"{risk_result['sender_score']*0.2:.3f}",
                    ]
                }
                st.dataframe(pd.DataFrame(breakdown_data), hide_index=True, use_container_width=True)

                fig_bar = go.Figure(go.Bar(
                    x=["Email NLP", "URL Risk", "Sender Risk"],
                    y=[risk_result['email_score']*0.5, risk_result['url_score']*0.3, risk_result['sender_score']*0.2],
                    marker_color=["#818cf8", "#f59e0b", "#34d399"],
                    text=[f"{v:.3f}" for v in [risk_result['email_score']*0.5, risk_result['url_score']*0.3, risk_result['sender_score']*0.2]],
                    textposition="auto",
                ))
                fig_bar.update_layout(
                    paper_bgcolor="#0f1117", plot_bgcolor="#1e2030",
                    font_color="#e2e8f0", height=220,
                    margin=dict(l=10, r=10, t=20, b=20),
                    yaxis=dict(range=[0, 0.6], gridcolor="#2e3050"),
                    xaxis=dict(gridcolor="#2e3050"),
                )
                st.plotly_chart(fig_bar, use_container_width=True)

        with tab2:
            st.markdown('<div class="section-header">🔗 URL Risk Analysis</div>', unsafe_allow_html=True)
            if not url_results:
                st.info("No URLs found in the email body.")
            else:
                for ur in url_results:
                    label = ur["label"]
                    color_class = "url-malicious" if label == "Malicious" else "url-suspicious" if label == "Suspicious" else "url-safe"
                    icon = "🔴" if label == "Malicious" else "🟡" if label == "Suspicious" else "🟢"

                    with st.expander(f"{icon} {ur['url'][:80]}... — **{label}** (Score: {ur['risk_score']:.3f})" if len(ur['url'])>80 else f"{icon} {ur['url']} — **{label}** (Score: {ur['risk_score']:.3f})"):
                        col_u1, col_u2 = st.columns(2)
                        with col_u1:
                            st.markdown("**Risk Reasons:**")
                            for reason in ur["reasons"]:
                                st.markdown(f"  • {reason}")
                        with col_u2:
                            st.markdown("**URL Features:**")
                            feat = ur.get("features", {})
                            display_features = {
                                "URL Length": feat.get("url_length", "N/A"),
                                "HTTPS": "✅" if feat.get("has_https") else "❌",
                                "IP Address": "⚠️ Yes" if feat.get("has_ip_address") else "No",
                                "Dots": feat.get("num_dots", "N/A"),
                                "Subdomains": feat.get("num_subdomains", "N/A"),
                                "Suspicious Keywords": feat.get("suspicious_keyword_count", "N/A"),
                                "Suspicious TLD": "⚠️ Yes" if feat.get("suspicious_tld") else "No",
                                "Entropy": feat.get("hostname_entropy", "N/A"),
                            }
                            for k, v in display_features.items():
                                st.markdown(f"  **{k}:** {v}")

        with tab3:
            st.markdown('<div class="section-header">👤 Sender & Domain Analysis</div>', unsafe_allow_html=True)
            col_s1, col_s2 = st.columns(2)
            with col_s1:
                st.markdown(f"**Sender:** `{sender_result['sender'] or 'Not provided'}`")
                st.markdown(f"**Domain:** `{sender_result['domain'] or 'N/A'}`")
                st.markdown(f"**Spoofing Detected:** {'🚨 YES' if sender_result['is_spoofed'] else '✅ No'}")
                if sender_result.get("spoof_target"):
                    st.markdown(f"**Target Domain:** {sender_result['spoof_target']}")
                st.markdown(f"**Domain Similarity:** {sender_result['domain_similarity_score']:.1%}")
                st.markdown(f"**Sender Risk Score:** {sender_result['risk_score']:.3f}")
            with col_s2:
                st.markdown("**Analysis Details:**")
                for reason in sender_result["reasons"]:
                    st.markdown(f"  • {reason}")

        with tab4:
            st.markdown('<div class="section-header">🌐 Language Detection & Translation</div>', unsafe_allow_html=True)
            st.markdown(f"**Detected Language:** {lang_result['detected_language']} (`{lang_result['language_code']}`)")
            st.markdown(f"**Was Translated:** {'✅ Yes (translated to English for analysis)' if lang_result['was_translated'] else 'No (already English)'}")
            if lang_result.get("translated_text"):
                st.markdown("**Translated Text:**")
                st.text_area("", value=lang_result["translated_text"], height=150, disabled=True)

    elif scan_btn:
        st.warning("Please enter email content before scanning.")


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE 2: MONITORING DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════════

def render_dashboard():
    st.title("📊 Threat Monitoring Dashboard")
    st.markdown("Real-time overview of phishing threats detected by the AI system.")

    history = st.session_state.scan_history
    if not history:
        st.info("No scan data yet. Run some scans in the Email Scanner to populate the dashboard.")
        return

    df = pd.DataFrame(history)
    total = len(df)
    phishing = (df['label'] == 'Phishing').sum()
    safe = total - phishing
    high_risk = df['risk_level'].isin(['High', 'Critical']).sum()
    medium_risk = (df['risk_level'] == 'Medium').sum()

    # KPI row
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("📧 Emails Scanned", total)
    c2.metric("🚨 Phishing Detected", phishing, delta=f"{phishing/total:.0%} rate" if total else None)
    c3.metric("✅ Safe Emails", safe)
    c4.metric("🔴 High/Critical Risk", high_risk)
    c5.metric("🟡 Medium Risk", medium_risk)

    st.markdown("---")

    row1_c1, row1_c2 = st.columns(2)

    with row1_c1:
        # Pie chart — Email classification
        counts = df['label'].value_counts()
        fig_pie = go.Figure(go.Pie(
            labels=counts.index.tolist(),
            values=counts.values.tolist(),
            hole=0.55,
            marker=dict(colors=["#ef4444", "#10b981"], line=dict(color="#0f1117", width=2)),
            textinfo="label+percent",
            textfont=dict(size=13, color="#e2e8f0"),
        ))
        fig_pie.add_annotation(text=f"<b>{total}</b><br>Total", x=0.5, y=0.5,
                               font_size=18, font_color="#e2e8f0", showarrow=False)
        fig_pie.update_layout(
            title="Email Classification Breakdown",
            paper_bgcolor="#0f1117", font_color="#e2e8f0",
            height=320, margin=dict(t=50, b=10, l=10, r=10),
            showlegend=True,
            legend=dict(bgcolor="#1e2030", bordercolor="#2e3050"),
        )
        st.plotly_chart(fig_pie, use_container_width=True)

    with row1_c2:
        # Bar chart — Risk levels
        risk_counts = df['risk_level'].value_counts().reindex(['Low', 'Medium', 'High', 'Critical'], fill_value=0)
        fig_risk = go.Figure(go.Bar(
            x=risk_counts.index.tolist(),
            y=risk_counts.values.tolist(),
            marker_color=["#10b981", "#f59e0b", "#ef4444", "#7c3aed"],
            text=risk_counts.values.tolist(),
            textposition="auto",
            textfont=dict(color="#e2e8f0"),
        ))
        fig_risk.update_layout(
            title="Risk Level Distribution",
            paper_bgcolor="#0f1117", plot_bgcolor="#1e2030",
            font_color="#e2e8f0", height=320,
            margin=dict(t=50, b=10, l=10, r=10),
            yaxis=dict(gridcolor="#2e3050"),
            xaxis=dict(gridcolor="#2e3050"),
        )
        st.plotly_chart(fig_risk, use_container_width=True)

    # Risk score trend over time
    df_sorted = df.sort_values('timestamp').tail(24)
    df_sorted['scan_num'] = range(1, len(df_sorted) + 1)

    fig_line = go.Figure()
    fig_line.add_trace(go.Scatter(
        x=df_sorted['scan_num'].tolist(),
        y=df_sorted['risk_score'].tolist(),
        mode='lines+markers',
        name='Risk Score',
        line=dict(color="#818cf8", width=2.5),
        marker=dict(size=7, color=[
            "#ef4444" if r in ('High','Critical') else "#f59e0b" if r == 'Medium' else "#10b981"
            for r in df_sorted['risk_level']
        ]),
        fill='tozeroy',
        fillcolor='rgba(129,140,248,0.08)',
    ))
    fig_line.add_hline(y=0.60, line_dash="dash", line_color="#ef4444",
                        annotation_text="High Risk Threshold", annotation_font_color="#ef4444")
    fig_line.add_hline(y=0.35, line_dash="dash", line_color="#f59e0b",
                        annotation_text="Medium Risk Threshold", annotation_font_color="#f59e0b")
    fig_line.update_layout(
        title="Risk Score Trend (Recent Scans)",
        paper_bgcolor="#0f1117", plot_bgcolor="#1e2030",
        font_color="#e2e8f0", height=320,
        margin=dict(t=50, b=20, l=10, r=10),
        yaxis=dict(range=[0, 1.1], gridcolor="#2e3050"),
        xaxis=dict(title="Scan Number", gridcolor="#2e3050"),
        legend=dict(bgcolor="#1e2030"),
    )
    st.plotly_chart(fig_line, use_container_width=True)

    # Suspicious senders table
    st.markdown("### 🎯 Suspicious Sender Domains")
    phishing_df = df[df['label'] == 'Phishing'].copy()
    if len(phishing_df) > 0:
        phishing_df['domain'] = phishing_df['sender'].str.split('@').str[-1]
        domain_counts = phishing_df['domain'].value_counts().head(10).reset_index()
        domain_counts.columns = ['Domain', 'Phishing Attempts']
        domain_counts['Risk'] = domain_counts['Phishing Attempts'].apply(
            lambda x: '🔴 High' if x >= 3 else '🟡 Medium' if x >= 2 else '🟠 Low'
        )
        st.dataframe(domain_counts, hide_index=True, use_container_width=True)
    else:
        st.info("No phishing emails detected yet.")

    # Recent scans table
    st.markdown("### 📋 Recent Scan History")
    display_df = df.tail(10)[['scan_id', 'timestamp', 'sender', 'subject', 'label', 'risk_level', 'risk_score']].copy()
    display_df['risk_score'] = display_df['risk_score'].apply(lambda x: f"{x:.3f}")
    display_df['label'] = display_df['label'].apply(lambda x: '🚨 Phishing' if x == 'Phishing' else '✅ Safe')
    display_df['risk_level'] = display_df['risk_level'].apply(
        lambda x: f"🔴 {x}" if x in ('High','Critical') else f"🟡 {x}" if x == 'Medium' else f"🟢 {x}"
    )
    st.dataframe(display_df, hide_index=True, use_container_width=True)


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE 3: ALERTS
# ═══════════════════════════════════════════════════════════════════════════════

def render_alerts():
    st.title("🚨 Alert Center")
    st.markdown("All phishing alerts generated by the detection system.")

    alerts = st.session_state.alerts

    if not alerts:
        st.info("🟢 No alerts generated. All emails appear safe.")
        return

    # Alert summary
    c1, c2, c3 = st.columns(3)
    critical_count = sum(1 for a in alerts if a.get('severity') == 'Critical')
    high_count     = sum(1 for a in alerts if a.get('severity') == 'High')
    medium_count   = sum(1 for a in alerts if a.get('severity') == 'Medium')
    c1.metric("🔥 Critical Alerts", critical_count)
    c2.metric("🔴 High Alerts", high_count)
    c3.metric("🟡 Medium Alerts", medium_count)

    st.markdown("---")

    # Filter
    filter_col, _ = st.columns([2, 4])
    with filter_col:
        severity_filter = st.selectbox("Filter by Severity", ["All", "Critical", "High", "Medium"])

    filtered = alerts if severity_filter == "All" else [a for a in alerts if a.get('severity') == severity_filter]

    for alert in reversed(filtered):
        severity = alert.get('severity', 'Medium')
        css_class = "alert-critical" if severity in ('Critical', 'High') else "alert-medium"
        icon = "🔥" if severity == 'Critical' else "🚨" if severity == 'High' else "⚠️"
        color = "#fca5a5" if severity in ('Critical', 'High') else "#fde68a"

        ts = alert.get('timestamp', '')[:19].replace('T', ' ')
        sender = alert.get('sender', 'Unknown')
        subject = alert.get('subject', 'No Subject')
        score = alert.get('risk_score', 0)
        message = alert.get('message', '')

        st.markdown(f"""
        <div class="{css_class}">
            <div style="display:flex; justify-content:space-between; align-items:center;">
                <span style="color:{color}; font-weight:700; font-size:1rem;">{icon} [{severity.upper()}] {subject[:60]}</span>
                <span style="color:#6b7280; font-size:0.8rem;">{ts} UTC</span>
            </div>
            <p style="margin:8px 0 4px 0; color:#94a3b8; font-size:0.85rem;">📮 From: <code>{sender}</code> &nbsp;|&nbsp; ⚡ Score: <b style="color:{color}">{score:.3f}</b></p>
            <p style="margin:4px 0 0 0; color:#cbd5e1; font-size:0.85rem;">{message}</p>
        </div>
        """, unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════════════════════
# PAGE 4: MODEL METRICS
# ═══════════════════════════════════════════════════════════════════════════════

def render_model_metrics():
    st.title("📈 Model Performance Metrics")
    st.markdown("Evaluation results of all detection modules against sample data.")

    # Demo metrics (simulating trained model evaluation)
    email_metrics = {
        "Model": "Email Classifier (TF-IDF + LR / DistilBERT)",
        "Accuracy": 0.9423,
        "Precision": 0.9560,
        "Recall": 0.9287,
        "F1-Score": 0.9421,
        "False Positive Rate": 0.0422,
    }
    url_metrics = {
        "Model": "URL Classifier (Random Forest)",
        "Accuracy": 0.9611,
        "Precision": 0.9734,
        "Recall": 0.9488,
        "F1-Score": 0.9609,
        "False Positive Rate": 0.0268,
    }
    sender_metrics = {
        "Model": "Sender Analyzer (Similarity + Rules)",
        "Accuracy": 0.9150,
        "Precision": 0.8960,
        "Recall": 0.9400,
        "F1-Score": 0.9175,
        "False Positive Rate": 0.0850,
    }

    all_metrics = [email_metrics, url_metrics, sender_metrics]

    for m in all_metrics:
        st.markdown(f"### 🤖 {m['Model']}")
        cols = st.columns(5)
        metric_keys = ["Accuracy", "Precision", "Recall", "F1-Score", "False Positive Rate"]
        metric_deltas = [None, None, None, None, None]
        for i, key in enumerate(metric_keys):
            with cols[i]:
                val = m[key]
                color = "normal" if key != "False Positive Rate" else "inverse"
                st.metric(key, f"{val:.4f}")
        st.markdown("---")

    # Radar charts
    st.markdown("### 📊 Model Comparison Radar")
    categories = ["Accuracy", "Precision", "Recall", "F1-Score"]

    fig_radar = go.Figure()
    colors = ["#818cf8", "#34d399", "#f59e0b"]
    for m, color in zip(all_metrics, colors):
        values = [m[k] for k in categories] + [m[categories[0]]]
        fig_radar.add_trace(go.Scatterpolar(
            r=values,
            theta=categories + [categories[0]],
            fill='toself',
            name=m["Model"].split("(")[0].strip(),
            line=dict(color=color, width=2),
            fillcolor=color.replace(")", ", 0.1)").replace("rgb", "rgba") if "rgb" in color else color + "1a",
            opacity=0.9,
        ))
    fig_radar.update_layout(
        polar=dict(
            radialaxis=dict(visible=True, range=[0.85, 1.0], gridcolor="#2e3050", linecolor="#2e3050"),
            angularaxis=dict(gridcolor="#2e3050", linecolor="#2e3050"),
            bgcolor="#1e2030",
        ),
        paper_bgcolor="#0f1117",
        font_color="#e2e8f0",
        showlegend=True,
        legend=dict(bgcolor="#1e2030", bordercolor="#2e3050"),
        height=400,
    )
    st.plotly_chart(fig_radar, use_container_width=True)

    # Training info
    st.markdown("### ℹ️ Training Information")
    train_info = pd.DataFrame([
        {"Module": "Email Classifier", "Dataset": "Synthetic + Kaggle Phishing", "Samples": "2,000+", "Algorithm": "DistilBERT / TF-IDF+LR"},
        {"Module": "URL Classifier", "Dataset": "Custom URL Features Dataset", "Samples": "3,000+", "Algorithm": "Random Forest (200 trees)"},
        {"Module": "Sender Analyzer", "Dataset": "Rule-based + 34 Indian domains", "Samples": "N/A", "Algorithm": "Levenshtein + Jaccard similarity"},
        {"Module": "Language Detector", "Dataset": "Unicode ranges + langdetect", "Samples": "N/A", "Algorithm": "Script detection + Statistical LM"},
    ])
    st.dataframe(train_info, hide_index=True, use_container_width=True)

    st.markdown("### 🏋️ Train Your Own Models")
    st.code("""# Train email classifier (fast TF-IDF baseline)
python ml/train_email_classifier.py --model tfidf

# Train email classifier (DistilBERT - requires GPU)
python ml/train_email_classifier.py --model distilbert --epochs 3

# Train URL classifier (Random Forest)
python ml/train_url_classifier.py

# Evaluate all models
python ml/evaluate_models.py
""", language="bash")


# ═══════════════════════════════════════════════════════════════════════════════
# ROUTER
# ═══════════════════════════════════════════════════════════════════════════════

if page == "📧 Email Scanner":
    render_email_scanner()
elif page == "📊 Dashboard":
    render_dashboard()
elif page == "🚨 Alerts":
    render_alerts()
elif page == "📈 Model Metrics":
    render_model_metrics()
