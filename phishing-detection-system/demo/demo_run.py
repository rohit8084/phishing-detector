"""
End-to-End Demo Script
AI-Powered Phishing Detection System for Indian Enterprises

Run: python demo/demo_run.py
"""

import sys
import time
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from colorama import init, Fore, Back, Style

init(autoreset=True)

from app.services.language_detector import detect_and_translate
from app.services.email_classifier import classify_email, highlight_suspicious_words
from app.services.url_analyzer import analyze_urls, extract_urls_from_text
from app.services.sender_analyzer import analyze_sender
from app.services.risk_scorer import compute_risk, generate_alert


def print_banner():
    print(Fore.CYAN + Style.BRIGHT + """
╔══════════════════════════════════════════════════════════════╗
║    🛡️  AI-Powered Phishing Detection System v1.0            ║
║    Built for Indian Enterprise Cybersecurity                 ║
╚══════════════════════════════════════════════════════════════╝
""")


def print_separator():
    print(Fore.BLUE + "─" * 65)


def risk_color(level: str):
    colors = {
        "Low": Fore.GREEN,
        "Medium": Fore.YELLOW,
        "High": Fore.RED,
        "Critical": Fore.MAGENTA + Style.BRIGHT,
    }
    return colors.get(level, Fore.WHITE)


DEMO_EMAILS = [
    {
        "name": "🔴 English Phishing — SBI KYC Scam",
        "subject": "URGENT: SBI Account KYC Verification Required",
        "sender": "alert@sbi-secure-login.xyz",
        "body": """Dear Valued Customer,

URGENT NOTICE: Your SBI account has been SUSPENDED due to incomplete KYC verification.
Click here immediately to verify your KYC: http://sbi-kyc-update.xyz/verify?token=abc123
You must provide your Aadhaar number, PAN card, and password. 
Failure to comply will result in permanent account suspension within 24 hours.

State Bank of India Security Team"""
    },
    {
        "name": "🔴 Hindi Phishing — UPI Fraud",
        "subject": "आपका UPI खाता ब्लॉक किया गया है",
        "sender": "noreply@upi-secure.ml",
        "body": """प्रिय ग्राहक,
आपका UPI खाता संदिग्ध गतिविधि के कारण ब्लॉक कर दिया गया है।
अपना खाता तुरंत सक्रिय करें: http://upi-secure-verify.ml/activate
OTP और पासवर्ड दर्ज करें। यह अंतिम चेतावनी है।"""
    },
    {
        "name": "🔴 Telugu Phishing — PhonePe Scam",
        "subject": "మీ PhonePe ఖాతా నిలిపివేయబడింది",
        "sender": "security@phonepe-alert.xyz",
        "body": """ప్రియమైన వినియోగదారు,
మీ PhonePe ఖాతాలో అసాధారణ లావాదేవీ గుర్తించబడింది.
ఖాతాను ధృవీకరించండి: http://phonepe-secure-verify.tk/verify?user=victim
OTP మరియు పాస్‌వర్డ్ నమోదు చేయాలి. 24 గంటల్లో సత్వర చర్య తీసుకోండి!"""
    },
    {
        "name": "🔴 English Phishing — Income Tax Refund",
        "subject": "Income Tax Refund Rs.45,000 — Action Required",
        "sender": "refund@incometax-portal.top",
        "body": """Dear Taxpayer,
The Income Tax Department has processed your refund of Rs.45,000.
Verify your Aadhaar and bank details at: http://incometax-refund-verify.xyz/claim
Required: Aadhaar, PAN, bank account, NetBanking password.
Refund will be forfeited if not claimed within 72 hours.

Ministry of Finance, Government of India"""
    },
    {
        "name": "✅ Safe — HR Team Communication",
        "subject": "Q1 Performance Review Schedule",
        "sender": "hr@mycompany.in",
        "body": """Hi Team,

This is a reminder about our Q1 Performance Review scheduled for April 1-15.
Please complete your self-assessment on the HR portal: https://hr.mycompany.in/review

Regards,
Kavitha Sharma, HR Head

© 2026 MyCompany | Unsubscribe | Privacy Policy"""
    },
    {
        "name": "✅ Safe — Bank Statement Notification",
        "subject": "Your HDFC Bank Statement for March 2026",
        "sender": "statements@hdfcbank.com",
        "body": """Dear Customer,

Your monthly account statement for March 2026 is now available.

Account Number: XXXX XXXX 1234
Statement Period: March 1 - March 31, 2026

View and download your statement by logging into HDFC NetBanking at https://www.hdfcbank.com/netbanking

For queries: 1800-202-6161 | support@hdfcbank.com

Thank you for banking with us.
HDFC Bank Customer Care"""
    },
]


def scan_email(email: dict, idx: int) -> dict:
    """Run full pipeline on one email and return results."""
    print(f"\n{Fore.CYAN}[Demo {idx+1}/6] {email['name']}")
    print_separator()
    print(f"{Fore.WHITE}Subject : {email['subject']}")
    print(f"{Fore.WHITE}Sender  : {email['sender']}")
    print(f"{Fore.WHITE}Body    : {email['body'][:80].strip()}...")

    # Run pipeline
    lang  = detect_and_translate(email['body'])
    email_cls = classify_email(lang['analysis_text'], email['subject'])
    urls  = extract_urls_from_text(email['body'])
    url_results = analyze_urls(urls)
    sender = analyze_sender(email['sender'])
    risk  = compute_risk(email_cls['email_score'], url_results, sender['risk_score'])
    alert = generate_alert(risk, email_cls, url_results, sender)

    # Print results
    print()
    print(f"{Fore.BLUE}🌐 Language : {lang['detected_language']} ({lang['language_code']}){' → translated' if lang['was_translated'] else ''}")
    
    label_color = Fore.RED if email_cls['label'] == 'Phishing' else Fore.GREEN
    print(f"{label_color}📧 Email   : {email_cls['label']} ({email_cls['confidence']:.1%} confidence)")

    if urls:
        for u in url_results[:2]:  # Show first 2 URLs
            url_c = Fore.RED if u['label'] == 'Malicious' else Fore.YELLOW if u['label'] == 'Suspicious' else Fore.GREEN
            print(f"{url_c}🔗 URL     : {u['url'][:55]}... → {u['label']} ({u['risk_score']:.3f})")

    if sender['is_spoofed']:
        print(f"{Fore.RED}👤 Sender  : ⚠️  SPOOFED — targeting {sender['spoof_target']}")
    else:
        print(f"{Fore.GREEN}👤 Sender  : Domain appears legitimate")

    rc = risk_color(risk['risk_level'])
    print(f"{rc}⚡ RISK    : {risk['risk_level'].upper()} (Score: {risk['risk_score']:.3f})")
    print(f"   Formula: 0.5×{email_cls['email_score']:.3f} + 0.3×{risk['url_score']:.3f} + 0.2×{sender['risk_score']:.3f} = {risk['risk_score']:.3f}")

    if alert['generated']:
        print(f"{Fore.RED}🚨 ALERT  : [{alert['severity']}] {alert['message']}")
        print(f"   Action : {alert['recommended_action']}")
    else:
        print(f"{Fore.GREEN}✅ Alert   : No alert generated (Low risk)")

    if email_cls['suspicious_words']:
        print(f"{Fore.YELLOW}🔍 Suspicious words: {', '.join(email_cls['suspicious_words'][:6])}")

    return risk


def run_demo():
    print_banner()
    print(f"{Fore.WHITE}Running end-to-end phishing detection on 6 sample emails...")
    print(f"{Fore.WHITE}(4 phishing + 2 safe, including multilingual examples)\n")
    time.sleep(0.5)

    results = []
    for i, email in enumerate(DEMO_EMAILS):
        result = scan_email(email, i)
        results.append((email['name'], result))
        time.sleep(0.2)

    # Summary report
    print(f"\n\n{Fore.CYAN + Style.BRIGHT}{'='*65}")
    print(f"{Fore.CYAN + Style.BRIGHT}  📊 DETECTION SUMMARY REPORT")
    print(f"{Fore.CYAN + Style.BRIGHT}{'='*65}")
    print(f"\n{'Email':<45} {'Risk Level':<12} {'Score':>6}")
    print("─" * 65)
    for name, result in results:
        rc = risk_color(result['risk_level'])
        print(f"{rc}{name:<45} {result['risk_level']:<12} {result['risk_score']:>6.3f}")

    phishing_count = sum(1 for _, r in results if r['risk_level'] in ('High', 'Critical'))
    print(f"\n{Fore.WHITE}Total scanned : 6 emails")
    print(f"{Fore.RED}Phishing/High : {phishing_count}")
    print(f"{Fore.GREEN}Safe/Low      : {len(results) - phishing_count}")
    print(f"\n{Fore.CYAN}✅ Demo complete! Launch the dashboard for full visualization:")
    print(f"{Fore.WHITE}   streamlit run frontend/app.py")
    print(f"{Fore.WHITE}   uvicorn app.main:app --reload  (for REST API)\n")


if __name__ == "__main__":
    run_demo()
