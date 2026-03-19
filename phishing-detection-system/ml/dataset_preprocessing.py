"""
Dataset Preprocessing Script
Supports: Enron Spam, Kaggle phishing email datasets, Nazario corpus.
Produces clean train/test splits ready for model training.
"""

import os
import re
import csv
import json
import logging
import random
from pathlib import Path
from typing import Tuple, List, Dict

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent.parent / "data"
OUTPUT_DIR = Path(__file__).parent / "processed"
OUTPUT_DIR.mkdir(exist_ok=True)


# ─── Text Cleaning ────────────────────────────────────────────────────────────

def clean_email_text(text: str) -> str:
    """Clean email body text."""
    # Remove HTML tags
    text = re.sub(r'<[^>]+>', ' ', text)
    # Remove email headers (lines with colon before main body)
    lines = text.splitlines()
    body_lines = []
    header_done = False
    for line in lines:
        if not header_done and re.match(r'^[A-Za-z\-]+:\s', line):
            continue
        header_done = True
        body_lines.append(line)
    text = ' '.join(body_lines)
    # Collapse whitespace
    text = re.sub(r'\s+', ' ', text)
    # Remove URLs (for text-only features)
    text = re.sub(r'https?://\S+', ' [URL] ', text)
    return text.strip()[:2048]  # cap length


def load_kaggle_phishing_csv(filepath: str) -> pd.DataFrame:
    """
    Load Kaggle-style phishing email CSV.
    Expected columns: 'text'/'body'/'content' and 'label'/'class'/'spam'.
    """
    df = pd.read_csv(filepath, encoding='utf-8', on_bad_lines='skip')
    logger.info(f"Loaded {len(df)} rows from {filepath}")
    logger.info(f"Columns: {list(df.columns)}")

    # Normalize column names
    col_map = {}
    for col in df.columns:
        lc = col.lower().strip()
        if lc in ('text', 'body', 'content', 'email', 'message'):
            col_map[col] = 'text'
        elif lc in ('label', 'class', 'spam', 'target', 'category'):
            col_map[col] = 'label'
    df = df.rename(columns=col_map)

    if 'text' not in df.columns or 'label' not in df.columns:
        raise ValueError(f"Cannot find text/label columns. Available: {list(df.columns)}")

    # Normalize labels to 0 (safe) / 1 (phishing)
    label_maps = {
        'spam': 1, 'phishing': 1, 'ham': 0, 'safe': 0, 'legitimate': 0,
        '1': 1, '0': 0, 1: 1, 0: 0,
        'Phishing': 1, 'Safe': 0, 'Spam': 1, 'Ham': 0,
    }
    df['label'] = df['label'].map(label_maps).fillna(0).astype(int)
    df['text'] = df['text'].fillna('').apply(clean_email_text)
    df = df[df['text'].str.len() > 20].reset_index(drop=True)

    return df[['text', 'label']]


def load_enron_directory(root_dir: str) -> pd.DataFrame:
    """
    Load Enron spam dataset from directory structure.
    Expected: root/{spam,ham}/*.txt
    """
    records = []
    for label_name, label_val in [('spam', 1), ('ham', 0)]:
        folder = Path(root_dir) / label_name
        if not folder.exists():
            logger.warning(f"Directory not found: {folder}")
            continue
        for f in folder.glob('*.txt'):
            try:
                text = f.read_text(encoding='utf-8', errors='ignore')
                records.append({'text': clean_email_text(text), 'label': label_val})
            except Exception as e:
                logger.debug(f"Skip {f}: {e}")

    df = pd.DataFrame(records)
    logger.info(f"Loaded {len(df)} Enron emails ({df['label'].sum()} spam)")
    return df


def generate_synthetic_dataset(n_samples: int = 2000) -> pd.DataFrame:
    """
    Generate a synthetic phishing/safe email dataset for demo/testing.
    Covers English, and representative patterns from Indian-language contexts.
    """
    random.seed(42)
    np.random.seed(42)

    PHISHING_TEMPLATES = [
        "URGENT: Your {bank} account has been suspended. Click here to verify: http://secure-{bank}-login.xyz/verify",
        "Dear Customer, Your KYC is pending. Update immediately at http://{bank}-kyc-update.tk",
        "Congratulations! You have won Rs.50,000 lottery prize. Send your Aadhaar details to claim.",
        "Your HDFC credit card has been blocked. Call 1800-000-XXXX or click: http://hdfcbank-alert.xyz",
        "Income Tax Department: You have a pending refund of Rs.{amount}. Verify Aadhaar at http://incometax-refund.top",
        "UPI Alert: Suspicious transaction detected on your account. Confirm OTP at http://upi-secure.ml",
        "Dear User, Your Paytm wallet will expire. Reactivate now: http://paytm-kyc.cf/activate",
        "SBI YONO: Your account has been flagged. Enter credentials at http://sbi-secure-yono.tk",
        "IRCTC: Your account password expires today. Reset at http://irctc-login.xyz/reset",
        "Aadhaar Notice: Your Aadhaar card is invalid. Update at http://uidai-update.ga/verify",
        "Immediate Action Required: Your PAN card is linked to black money. Verify now.",
        "PhonePe Security: Unusual login detected. Verify OTP immediately to avoid suspension.",
        "EPFO: Your EPF withdrawal of Rs.{amount} is pending. Submit KYC at http://epfindia-kyc.ml",
        "Amazon India: You are selected for exclusive reward. Claim at http://amazon-prize.xyz",
        "Dear Customer, Your bank account will be closed in 24 hours. Act now.",
    ]

    SAFE_TEMPLATES = [
        "Hi {name}, please find attached the meeting agenda for tomorrow's strategy session.",
        "Your monthly statement for {bank} account ending in XXXX is now available.",
        "Thank you for your order #{order}. Expected delivery: {date}. Track your shipment.",
        "Newsletter: Top 5 investment tips for 2024. Unsubscribe from our mailing list anytime.",
        "Team meeting rescheduled to 3 PM IST. Please update your calendars accordingly.",
        "Your flight booking PNR {pnr} is confirmed. Check in opens 48 hours before departure.",
        "Salary credited: Rs.{amount} deposited to your account on {date}. Regards, Payroll Team.",
        "Your insurance premium of Rs.{amount} is due on {date}. Auto-debit will be processed.",
        "Welcome to our webinar on AI in Finance. Join link: https://zoom.us/j/{meeting_id}",
        "Monthly report attached. Please review figures and revert by EOD. Thanks, Accounts.",
        "Your subscription to {service} has been renewed for another year. Invoice attached.",
        "Reminder: Project deliverable submission deadline is {date}. Please plan accordingly.",
        "Pan-India sale starts tomorrow! Browse deals at https://www.flipkart.com/sale",
        "Training session completion certificate attached. Well done on completing the course!",
        "Policy update: Our privacy policy has been updated. View details on our website.",
    ]

    records = []
    amounts = ["5,000", "12,500", "25,000", "50,000", "1,00,000"]
    banks = ["sbi", "hdfc", "icici", "axis", "paytm"]
    names = ["Rahul", "Priya", "Arun", "Sunita", "Vikram"]
    dates = ["March 20", "March 25", "April 1", "April 5"]

    # Phishing emails
    for _ in range(n_samples // 2):
        tmpl = random.choice(PHISHING_TEMPLATES)
        text = tmpl.format(
            bank=random.choice(banks),
            amount=random.choice(amounts),
            name=random.choice(names),
            date=random.choice(dates),
        )
        # Add some variation
        if random.random() > 0.7:
            text = text.upper()
        records.append({'text': text, 'label': 1})

    # Safe emails
    for _ in range(n_samples // 2):
        tmpl = random.choice(SAFE_TEMPLATES)
        text = tmpl.format(
            bank=random.choice(["HDFC Bank", "SBI", "ICICI Bank"]),
            amount=random.choice(amounts),
            name=random.choice(names),
            date=random.choice(dates),
            order=str(random.randint(100000, 999999)),
            pnr=str(random.randint(1000000, 9999999)),
            meeting_id=str(random.randint(10000000, 99999999)),
            service=random.choice(["Jira", "Slack", "Google Workspace", "Microsoft 365"]),
        )
        records.append({'text': text, 'label': 0})

    df = pd.DataFrame(records).sample(frac=1, random_state=42).reset_index(drop=True)
    logger.info(f"Generated {len(df)} synthetic samples ({df['label'].sum()} phishing)")
    return df


def preprocess_and_split(df: pd.DataFrame, test_size: float = 0.2) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Split into train and test sets, stratified."""
    train_df, test_df = train_test_split(
        df, test_size=test_size, stratify=df['label'], random_state=42
    )
    logger.info(f"Train: {len(train_df)} | Test: {len(test_df)}")
    return train_df.reset_index(drop=True), test_df.reset_index(drop=True)


def save_splits(train_df: pd.DataFrame, test_df: pd.DataFrame, prefix: str = "email"):
    """Save train and test splits to CSV."""
    train_path = OUTPUT_DIR / f"{prefix}_train.csv"
    test_path  = OUTPUT_DIR / f"{prefix}_test.csv"
    train_df.to_csv(train_path, index=False)
    test_df.to_csv(test_path, index=False)
    logger.info(f"Saved: {train_path} | {test_path}")
    return str(train_path), str(test_path)


if __name__ == "__main__":
    print("=" * 60)
    print("Dataset Preprocessing — AI Phishing Detection System")
    print("=" * 60)

    # Option 1: Use a real CSV dataset if available
    csv_path = DATA_DIR / "phishing_emails.csv"
    if csv_path.exists():
        print(f"Found dataset: {csv_path}")
        df = load_kaggle_phishing_csv(str(csv_path))
    else:
        print("No real dataset found. Generating synthetic dataset...")
        df = generate_synthetic_dataset(n_samples=2000)

    print(f"\nDataset shape: {df.shape}")
    print(f"Label distribution:\n{df['label'].value_counts()}")

    train_df, test_df = preprocess_and_split(df)
    save_splits(train_df, test_df)

    print("\n✅ Preprocessing complete! Files saved to ml/processed/")
