"""
Model Evaluation Script
Computes Accuracy, Precision, Recall, F1-Score, and False Positive Rate
for all trained models. Can also run evaluation against demo samples.
"""

import sys
import json
import logging
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, Optional

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

SCRIPT_DIR = Path(__file__).parent
MODELS_DIR = SCRIPT_DIR / "saved_models"
PROCESSED  = SCRIPT_DIR / "processed"

sys.path.insert(0, str(SCRIPT_DIR.parent))


# ─── Metrics ─────────────────────────────────────────────────────────────────

def compute_metrics(y_true, y_pred, y_proba=None) -> Dict:
    """Compute full classification metrics."""
    from sklearn.metrics import (
        accuracy_score, precision_score, recall_score,
        f1_score, confusion_matrix, roc_auc_score,
        classification_report
    )

    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    f1   = f1_score(y_true, y_pred, zero_division=0)

    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0  # False Positive Rate

    result = {
        "accuracy":           round(float(acc),  4),
        "precision":          round(float(prec), 4),
        "recall":             round(float(rec),  4),
        "f1_score":           round(float(f1),   4),
        "false_positive_rate": round(float(fpr), 4),
        "true_positives":     int(tp),
        "true_negatives":     int(tn),
        "false_positives":    int(fp),
        "false_negatives":    int(fn),
    }

    if y_proba is not None:
        try:
            auc = roc_auc_score(y_true, y_proba)
            result["roc_auc"] = round(float(auc), 4)
        except Exception:
            pass

    return result


def print_metrics_table(metrics: Dict, model_name: str):
    """Pretty print metrics."""
    print(f"\n{'─' * 50}")
    print(f"  Model: {model_name}")
    print(f"{'─' * 50}")
    keys = ["accuracy", "precision", "recall", "f1_score", "false_positive_rate"]
    labels = ["Accuracy", "Precision", "Recall", "F1-Score", "False Positive Rate"]
    for k, label in zip(keys, labels):
        val = metrics.get(k, "N/A")
        bar = "█" * int(val * 30) if isinstance(val, float) else ""
        print(f"  {label:<22}: {val:.4f}  {bar}")
    if "roc_auc" in metrics:
        print(f"  {'ROC-AUC':<22}: {metrics['roc_auc']:.4f}")
    print(f"\n  Confusion Matrix:")
    print(f"  TN={metrics['true_negatives']}  FP={metrics['false_positives']}")
    print(f"  FN={metrics['false_negatives']}  TP={metrics['true_positives']}")
    print(f"{'─' * 50}")


# ─── Demo Evaluation (No Dataset Required) ───────────────────────────────────

DEMO_EMAILS = [
    # (text, true_label)
    ("URGENT: Your SBI account is suspended. Click http://sbi-secure.xyz to verify NOW!", 1),
    ("Your KYC is pending. Update at http://hdfc-kyc.tk immediately!", 1),
    ("Congratulations! You have won Rs.50,000 lottery. Send Aadhaar details to claim.", 1),
    ("Income Tax refund of Rs.25,000 pending. Verify at http://incometax-refund.top", 1),
    ("UPI Alert: Enter OTP at http://upi-secure.ml to avoid account suspension", 1),
    ("PhonePe Security Alert: Unusual login detected. Verify credentials NOW", 1),
    ("Meeting rescheduled to 3 PM IST. Please update your calendars.", 0),
    ("Your salary of Rs.45,000 has been credited. Regards, Payroll Team.", 0),
    ("Monthly newsletter: Investment tips for 2024. Unsubscribe anytime.", 0),
    ("Thank you for your order #1234567. Expected delivery March 20.", 0),
]

DEMO_URLS = [
    ("http://sbi-secure-login.xyz/verify", 1),
    ("http://hdfc-kyc-update.tk", 1),
    ("http://192.168.1.1/login", 1),
    ("http://paytm-kyc.cf/activate?user=abc&token=xyz", 1),
    ("http://amazon-prize-winner.xyz/claim", 1),
    ("https://www.hdfcbank.com/support", 0),
    ("https://www.sbi.co.in/portal", 0),
    ("https://www.irctc.co.in/nget/train-search", 0),
    ("https://google.com/search?q=phishing", 0),
    ("https://github.com/phishing-detection", 0),
]


def evaluate_demo_email_classifier():
    """Evaluate email classifier on demo samples."""
    from app.services.email_classifier import classify_email

    y_true, y_pred, y_proba = [], [], []
    print("\n📧 Email Classification Demo Results:")
    print(f"{'Text (truncated)':<50} {'True':>5} {'Pred':>8} {'Score':>6}")
    print("─" * 75)

    for text, true_label in DEMO_EMAILS:
        result = classify_email(text)
        pred = 1 if result["label"] == "Phishing" else 0
        score = result["email_score"]
        y_true.append(true_label)
        y_pred.append(pred)
        y_proba.append(score)

        status = "✅" if pred == true_label else "❌"
        label_str = "Phishing" if pred == 1 else "Safe    "
        print(f"{status} {text[:47]:.<47} {true_label:>5} {label_str:>8} {score:.3f}")

    metrics = compute_metrics(y_true, y_pred, y_proba)
    print_metrics_table(metrics, "Email Classifier (Rule-Based / Demo)")
    return metrics


def evaluate_demo_url_classifier():
    """Evaluate URL classifier on demo samples."""
    from app.services.url_analyzer import analyze_url

    y_true, y_pred, y_proba = [], [], []
    print("\n\n🔗 URL Risk Analysis Demo Results:")
    print(f"{'URL (truncated)':<50} {'True':>5} {'Pred':>10} {'Score':>6}")
    print("─" * 75)

    for url, true_label in DEMO_URLS:
        result = analyze_url(url)
        pred = 1 if result["label"] in ("Malicious", "Suspicious") else 0
        score = result["risk_score"]
        y_true.append(true_label)
        y_pred.append(pred)
        y_proba.append(score)

        status = "✅" if pred == true_label else "❌"
        label_str = result["label"]
        print(f"{status} {url[:47]:.<47} {true_label:>5} {label_str:>10} {score:.3f}")

    metrics = compute_metrics(y_true, y_pred, y_proba)
    print_metrics_table(metrics, "URL Classifier (Rule-Based / Demo)")
    return metrics


def evaluate_saved_models():
    """Evaluate saved model metrics if they exist."""
    print("\n\n📊 Saved Model Metrics:")
    for metrics_file in MODELS_DIR.glob("*_metrics.json"):
        try:
            with open(metrics_file) as f:
                metrics = json.load(f)
            model_name = metrics.get("model", metrics_file.stem)
            print(f"\n  [{model_name}]")
            for k, v in metrics.items():
                if k != "feature_importance" and isinstance(v, (int, float)):
                    print(f"    {k}: {v}")
        except Exception as e:
            logger.debug(f"Could not load {metrics_file}: {e}")


if __name__ == "__main__":
    print("=" * 60)
    print("Model Evaluation — AI Phishing Detection System")
    print("=" * 60)

    email_metrics = evaluate_demo_email_classifier()
    url_metrics   = evaluate_demo_url_classifier()
    evaluate_saved_models()

    # Summary
    print("\n\n📋 Summary Report")
    print("=" * 60)
    for model_name, metrics in [
        ("Email Classifier", email_metrics),
        ("URL Classifier", url_metrics),
    ]:
        print(f"\n  {model_name}:")
        print(f"    Accuracy  : {metrics['accuracy']:.4f}")
        print(f"    Precision : {metrics['precision']:.4f}")
        print(f"    Recall    : {metrics['recall']:.4f}")
        print(f"    F1-Score  : {metrics['f1_score']:.4f}")
        print(f"    FPR       : {metrics['false_positive_rate']:.4f}")

    print("\n✅ Evaluation complete!")
