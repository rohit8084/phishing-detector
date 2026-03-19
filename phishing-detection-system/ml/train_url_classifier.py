"""
URL Risk Classifier Training Script
Trains a Random Forest classifier on URL features.
The trained model is saved as ml/saved_models/url_classifier.pkl
"""

import json
import logging
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Tuple

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.metrics import classification_report, accuracy_score, f1_score, roc_auc_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

SCRIPT_DIR = Path(__file__).parent
DATA_DIR   = SCRIPT_DIR.parent / "data"
MODELS_DIR = SCRIPT_DIR / "saved_models"
MODELS_DIR.mkdir(exist_ok=True)

FEATURE_COLUMNS = [
    "url_length", "hostname_length", "num_dots", "num_hyphens",
    "num_underscores", "num_slashes", "num_query_params",
    "has_ip_address", "has_https", "has_at_symbol",
    "suspicious_keyword_count", "suspicious_tld",
    "hostname_entropy", "is_shortened", "num_subdomains",
    "path_length", "has_port", "num_special_chars",
]


def load_or_generate_url_dataset() -> pd.DataFrame:
    """Load URL dataset from CSV or generate synthetic."""
    csv_path = DATA_DIR / "sample_urls.csv"
    if csv_path.exists():
        df = pd.read_csv(csv_path)
        if 'url' in df.columns and 'label' in df.columns:
            logger.info(f"Loaded {len(df)} URLs from {csv_path}")
            return df

    # Generate synthetic URL feature dataset
    logger.info("Generating synthetic URL dataset...")
    return _generate_synthetic_url_data(n=3000)


def _generate_synthetic_url_data(n: int = 3000) -> pd.DataFrame:
    """Generate synthetic URL feature rows for training."""
    np.random.seed(42)
    records = []

    # Safe URL patterns
    for _ in range(n // 2):
        records.append({
            "url_length": np.random.randint(20, 80),
            "hostname_length": np.random.randint(8, 30),
            "num_dots": np.random.randint(1, 3),
            "num_hyphens": np.random.randint(0, 2),
            "num_underscores": 0,
            "num_slashes": np.random.randint(1, 4),
            "num_query_params": np.random.randint(0, 3),
            "has_ip_address": 0,
            "has_https": np.random.choice([0, 1], p=[0.1, 0.9]),
            "has_at_symbol": 0,
            "suspicious_keyword_count": np.random.randint(0, 2),
            "suspicious_tld": 0,
            "hostname_entropy": np.random.uniform(2.0, 3.5),
            "is_shortened": 0,
            "num_subdomains": np.random.randint(0, 2),
            "path_length": np.random.randint(5, 40),
            "has_port": 0,
            "num_special_chars": np.random.randint(0, 3),
            "label": 0,
        })

    # Malicious URL patterns
    for _ in range(n // 2):
        # Mix of different attack types
        attack = np.random.choice(["ip_based", "typosquatting", "long_url", "free_tld"])
        rec = {
            "url_length": np.random.randint(80, 250) if attack == "long_url" else np.random.randint(30, 120),
            "hostname_length": np.random.randint(20, 60),
            "num_dots": np.random.randint(3, 8),
            "num_hyphens": np.random.randint(1, 5),
            "num_underscores": np.random.randint(0, 3),
            "num_slashes": np.random.randint(3, 10),
            "num_query_params": np.random.randint(2, 8),
            "has_ip_address": 1 if attack == "ip_based" else 0,
            "has_https": np.random.choice([0, 1], p=[0.7, 0.3]),
            "has_at_symbol": np.random.choice([0, 1], p=[0.8, 0.2]),
            "suspicious_keyword_count": np.random.randint(2, 7),
            "suspicious_tld": 1 if attack == "free_tld" else np.random.choice([0, 1], p=[0.6, 0.4]),
            "hostname_entropy": np.random.uniform(3.5, 5.0),
            "is_shortened": np.random.choice([0, 1], p=[0.7, 0.3]),
            "num_subdomains": np.random.randint(2, 5),
            "path_length": np.random.randint(30, 150),
            "has_port": np.random.choice([0, 1], p=[0.8, 0.2]),
            "num_special_chars": np.random.randint(3, 12),
            "label": 1,
        }
        records.append(rec)

    df = pd.DataFrame(records).sample(frac=1, random_state=42).reset_index(drop=True)
    logger.info(f"Generated {len(df)} URL samples ({df['label'].sum()} malicious)")
    return df


def extract_features_from_url_column(df: pd.DataFrame) -> pd.DataFrame:
    """If CSV has 'url' column, extract features using url_analyzer."""
    import sys
    sys.path.insert(0, str(SCRIPT_DIR.parent))
    from app.services.url_analyzer import extract_url_features

    feature_rows = []
    for url in df['url']:
        feat = extract_url_features(str(url))
        feat['label'] = 0  # placeholder
        feature_rows.append(feat)

    feat_df = pd.DataFrame(feature_rows)
    feat_df['label'] = df['label'].values
    return feat_df


def train_random_forest(X_train, X_test, y_train, y_test) -> Tuple:
    """Train and evaluate Random Forest classifier."""
    logger.info("Training Random Forest classifier...")

    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=5,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)

    y_pred  = rf.predict(X_test)
    y_proba = rf.predict_proba(X_test)[:, 1]
    acc  = accuracy_score(y_test, y_pred)
    f1   = f1_score(y_test, y_pred)
    auc  = roc_auc_score(y_test, y_proba)
    report = classification_report(y_test, y_pred, target_names=["Safe", "Malicious"])

    logger.info(f"\n{report}")
    logger.info(f"Accuracy: {acc:.4f} | F1: {f1:.4f} | AUC: {auc:.4f}")

    # Feature importance
    feat_imp = dict(sorted(zip(FEATURE_COLUMNS, rf.feature_importances_),
                           key=lambda x: x[1], reverse=True))
    logger.info("\nTop 5 Features:")
    for i, (k, v) in enumerate(feat_imp.items()):
        if i >= 5:
            break
        logger.info(f"  {k}: {v:.4f}")

    metrics = {
        "model": "Random Forest",
        "accuracy": round(acc, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(auc, 4),
        "feature_importance": {k: round(float(v), 4) for k, v in feat_imp.items()},
    }
    return rf, metrics


if __name__ == "__main__":
    print("=" * 60)
    print("URL Risk Classifier Training")
    print("=" * 60)

    df = load_or_generate_url_dataset()

    # If URL column present, extract features
    if 'url' in df.columns and FEATURE_COLUMNS[0] not in df.columns:
        df = extract_features_from_url_column(df)

    # Fill any missing feature columns with 0
    for col in FEATURE_COLUMNS:
        if col not in df.columns:
            df[col] = 0

    X = df[FEATURE_COLUMNS].values
    y = df['label'].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    print(f"Train: {len(X_train)} | Test: {len(X_test)}")

    model, metrics = train_random_forest(X_train, X_test, y_train, y_test)

    # Save model
    model_path = MODELS_DIR / "url_classifier.pkl"
    joblib.dump(model, model_path)
    print(f"\n✅ Model saved → {model_path}")

    # Save metrics
    metrics_path = MODELS_DIR / "url_classifier_metrics.json"
    with open(metrics_path, 'w') as f:
        json.dump(metrics, f, indent=2)
    print(f"   Metrics saved → {metrics_path}")
    print(f"\n   Accuracy : {metrics['accuracy']:.4f}")
    print(f"   F1-Score : {metrics['f1_score']:.4f}")
    print(f"   ROC-AUC  : {metrics['roc_auc']:.4f}")
