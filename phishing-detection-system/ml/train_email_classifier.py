"""
Email Phishing Classifier Training Script
Trains a TF-IDF + Logistic Regression model (fast, effective baseline)
and optionally fine-tunes DistilBERT for higher accuracy.
"""

import os
import json
import logging
import joblib
import numpy as np
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score, f1_score
from sklearn.model_selection import cross_val_score

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

SCRIPT_DIR  = Path(__file__).parent
PROCESSED   = SCRIPT_DIR / "processed"
MODELS_DIR  = SCRIPT_DIR / "saved_models"
MODELS_DIR.mkdir(exist_ok=True)


# ─── TF-IDF + Logistic Regression (Baseline) ─────────────────────────────────

def train_tfidf_classifier(train_df, test_df):
    """Train a TF-IDF + Logistic Regression phishing classifier."""
    logger.info("Training TF-IDF + Logistic Regression classifier...")

    X_train = train_df['text'].tolist()
    y_train = train_df['label'].tolist()
    X_test  = test_df['text'].tolist()
    y_test  = test_df['label'].tolist()

    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(
            max_features=50000,
            ngram_range=(1, 3),
            sublinear_tf=True,
            min_df=2,
            analyzer='word',
        )),
        ('clf', LogisticRegression(
            C=5.0,
            max_iter=300,
            class_weight='balanced',
            solver='saga',
            random_state=42,
        )),
    ])

    pipeline.fit(X_train, y_train)

    # Evaluation
    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)[:, 1]

    report = classification_report(y_test, y_pred, target_names=['Safe', 'Phishing'])
    acc = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    logger.info(f"\nClassification Report:\n{report}")
    logger.info(f"Accuracy: {acc:.4f} | F1-Score: {f1:.4f}")

    # Cross-validation
    cv_scores = cross_val_score(pipeline, X_train + X_test, y_train + y_test,
                                 cv=5, scoring='f1')
    logger.info(f"5-Fold CV F1: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Save model
    model_path = MODELS_DIR / "email_tfidf_classifier.pkl"
    joblib.dump(pipeline, model_path)
    logger.info(f"Saved TF-IDF classifier → {model_path}")

    # Save metrics
    metrics = {
        "model": "TF-IDF + Logistic Regression",
        "accuracy": round(acc, 4),
        "f1_score": round(f1, 4),
        "cv_f1_mean": round(float(cv_scores.mean()), 4),
        "cv_f1_std": round(float(cv_scores.std()), 4),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
    }
    metrics_path = MODELS_DIR / "email_classifier_metrics.json"
    with open(metrics_path, 'w') as f:
        json.dump(metrics, f, indent=2)
    logger.info(f"Saved metrics → {metrics_path}")

    return pipeline, metrics


# ─── DistilBERT Fine-Tuning (Full Model) ─────────────────────────────────────

def train_distilbert_classifier(train_df, test_df, epochs: int = 3,
                                  batch_size: int = 16):
    """
    Fine-tune DistilBERT for phishing email classification.
    Requires: transformers, torch, datasets
    """
    try:
        from transformers import (
            DistilBertTokenizerFast,
            DistilBertForSequenceClassification,
            TrainingArguments,
            Trainer,
        )
        from datasets import Dataset
        import torch
        logger.info("Starting DistilBERT fine-tuning...")
    except ImportError as e:
        logger.error(f"Required packages not found: {e}")
        logger.error("Install: pip install transformers torch datasets")
        return None

    MODEL_NAME = "distilbert-base-uncased"
    tokenizer = DistilBertTokenizerFast.from_pretrained(MODEL_NAME)

    def tokenize(batch):
        return tokenizer(batch['text'], truncation=True, padding='max_length',
                         max_length=256)

    # Build HuggingFace datasets
    train_hf = Dataset.from_pandas(train_df[['text', 'label']])
    test_hf  = Dataset.from_pandas(test_df[['text', 'label']])
    train_hf = train_hf.map(tokenize, batched=True)
    test_hf  = test_hf.map(tokenize, batched=True)

    model = DistilBertForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=2)

    output_dir = str(MODELS_DIR / "email_classifier")
    training_args = TrainingArguments(
        output_dir=output_dir,
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        logging_dir=str(MODELS_DIR / "logs"),
        logging_steps=50,
        fp16=torch.cuda.is_available(),
    )

    import evaluate
    metric = evaluate.load("f1")

    def compute_metrics(eval_pred):
        logits, labels = eval_pred
        preds = np.argmax(logits, axis=-1)
        return metric.compute(predictions=preds, references=labels)

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_hf,
        eval_dataset=test_hf,
        compute_metrics=compute_metrics,
        tokenizer=tokenizer,
    )

    trainer.train()
    trainer.save_model(output_dir)
    tokenizer.save_pretrained(output_dir)
    logger.info(f"✅ DistilBERT model saved → {output_dir}")

    return model


# ─── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    import pandas as pd

    parser = argparse.ArgumentParser(description="Train email phishing classifier")
    parser.add_argument("--model", choices=["tfidf", "distilbert"], default="tfidf",
                        help="Model to train (default: tfidf)")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch_size", type=int, default=16)
    args = parser.parse_args()

    print("=" * 60)
    print(f"Training Email Classifier — Model: {args.model.upper()}")
    print("=" * 60)

    # Load preprocessed data
    train_path = PROCESSED / "email_train.csv"
    test_path  = PROCESSED / "email_test.csv"

    if not train_path.exists():
        print("Processed data not found. Running preprocessing first...")
        import subprocess, sys
        subprocess.run([sys.executable, str(SCRIPT_DIR / "dataset_preprocessing.py")])

    train_df = pd.read_csv(train_path).fillna('')
    test_df  = pd.read_csv(test_path).fillna('')
    print(f"Train: {len(train_df)} | Test: {len(test_df)}")

    if args.model == "tfidf":
        model, metrics = train_tfidf_classifier(train_df, test_df)
        print(f"\n✅ Training complete!")
        print(f"   Accuracy  : {metrics['accuracy']:.4f}")
        print(f"   F1-Score  : {metrics['f1_score']:.4f}")
        print(f"   CV F1     : {metrics['cv_f1_mean']:.4f} ± {metrics['cv_f1_std']:.4f}")
    else:
        model = train_distilbert_classifier(train_df, test_df, args.epochs, args.batch_size)
        print("\n✅ DistilBERT training complete!")

    print(f"\nModel saved to: {MODELS_DIR}")
