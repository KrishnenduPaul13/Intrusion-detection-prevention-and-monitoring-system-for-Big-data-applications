#!/usr/bin/env python3
"""
=============================================================
 Real-Time Intrusion Detection System — ML Model Training
=============================================================
Trains Random Forest and Decision Tree classifiers on the
UNSW-NB15 dataset for network intrusion detection.

Usage:
    python train_model.py --dataset '/path/to/UNSW_NB15_training-set.csv'
=============================================================
"""

import os
import sys
import argparse
import time
import warnings
import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)

warnings.filterwarnings("ignore")

# ──────────────────────────────────────────────
#  UNSW-NB15 Configuration
# ──────────────────────────────────────────────
# Columns in the training/testing CSV (with headers)
CATEGORICAL_COLS = ["proto", "service", "state"]

# Columns to drop (not features — IPs, ports, identifiers, target)
DROP_COLS = ["id", "srcip", "sport", "dstip", "dsport", "attack_cat", "label"]

# Attack categories in UNSW-NB15
ATTACK_CATEGORIES = [
    "Normal", "Fuzzers", "Analysis", "Backdoors", "DoS",
    "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms"
]

# Official UNSW-NB15 column names (49 columns) for raw headerless CSVs
UNSW_COLUMNS = [
    "srcip", "sport", "dstip", "dsport", "proto",
    "state", "dur", "sbytes", "dbytes", "sttl",
    "dttl", "sloss", "dloss", "service", "sload",
    "dload", "spkts", "dpkts", "swin", "dwin",
    "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth",
    "res_bdy_len", "sjit", "djit", "stime", "ltime",
    "sintpkt", "dintpkt", "tcprtt", "synack", "ackdat",
    "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd",
    "is_ftp_login", "ct_ftp_cmd", "ct_srv_src", "ct_srv_dst",
    "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "label",
]


def banner(msg: str):
    """Print a formatted section banner."""
    print(f"\n{'='*60}")
    print(f"  {msg}")
    print(f"{'='*60}\n")


def load_dataset(path: str) -> pd.DataFrame:
    """Load the UNSW-NB15 CSV dataset, auto-detecting headers."""
    banner("Loading Dataset")
    print(f"  Path: {path}")

    # Peek at the first line to check for headers
    with open(path, 'r', encoding='utf-8-sig') as f:
        first_line = f.readline().strip()

    first_field = first_line.split(',')[0].strip()

    # If the first field looks like an IP address or number, no headers
    if '.' in first_field and any(c.isdigit() for c in first_field):
        print("  Detected: raw CSV without headers → applying UNSW-NB15 column names")
        df = pd.read_csv(path, header=None, names=UNSW_COLUMNS, low_memory=False)
    else:
        df = pd.read_csv(path, low_memory=False)

    # Clean column names (remove BOM, whitespace)
    df.columns = df.columns.str.strip().str.replace('\ufeff', '')

    print(f"  Rows : {len(df):,}")
    print(f"  Cols : {len(df.columns)}")
    print(f"  Columns: {list(df.columns)}")

    # Normalize attack_cat column
    if "attack_cat" in df.columns:
        df["attack_cat"] = df["attack_cat"].astype(str).str.strip()
        # Make "Normal" consistent
        df.loc[df["attack_cat"].isin(["", "nan", "None", "0"]), "attack_cat"] = "Normal"
        # Use binary label if attack_cat is missing
        if df["attack_cat"].nunique() <= 2:
            df.loc[df["label"] == 0, "attack_cat"] = "Normal"
            df.loc[df["label"] == 1, "attack_cat"] = "Attack"

        print(f"\n  Attack categories:\n{df['attack_cat'].value_counts()}\n")
    else:
        # Use binary label column
        df["attack_cat"] = df["label"].apply(lambda x: "Normal" if x == 0 else "Attack")
        print(f"\n  Using binary label → attack_cat")

    return df


def preprocess(df: pd.DataFrame):
    """
    Preprocess the UNSW-NB15 dataset:
      1. Handle missing values
      2. Encode categorical columns
      3. Prepare features and target
    """
    banner("Preprocessing")

    # Handle missing / infinite values
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # Get feature columns (all except drop cols)
    feature_cols = [c for c in df.columns if c not in DROP_COLS]
    print(f"  Feature columns ({len(feature_cols)}): {feature_cols[:10]}...")

    # Encode categorical features
    label_encoders = {}
    for col in CATEGORICAL_COLS:
        if col in df.columns:
            le = LabelEncoder()
            df[col] = le.fit_transform(df[col].astype(str))
            label_encoders[col] = le
            print(f"  Encoded '{col}' → {len(le.classes_)} classes")

    # Encode non-numeric columns that might remain
    for col in feature_cols:
        if df[col].dtype == 'object':
            le = LabelEncoder()
            df[col] = le.fit_transform(df[col].astype(str))
            label_encoders[col] = le
            print(f"  Encoded '{col}' → {len(le.classes_)} classes")

    # Encode target
    target_encoder = LabelEncoder()
    y = target_encoder.fit_transform(df["attack_cat"])
    print(f"  Target classes: {list(target_encoder.classes_)}")

    # Features
    X = df[feature_cols].values.astype(float)

    return X, y, label_encoders, target_encoder, feature_cols


def train_and_evaluate(X_train, X_test, y_train, y_test, target_encoder):
    """Train Random Forest & Decision Tree, evaluate both, return best model."""
    results = {}

    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100, max_depth=20, random_state=42, n_jobs=-1
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20, random_state=42
        ),
    }

    best_model = None
    best_f1 = -1.0

    for name, model in models.items():
        banner(f"Training {name}")
        t0 = time.time()
        model.fit(X_train, y_train)
        train_time = time.time() - t0
        print(f"  Training time: {train_time:.2f}s")

        t0 = time.time()
        y_pred = model.predict(X_test)
        pred_time = time.time() - t0

        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
        rec = recall_score(y_test, y_pred, average="weighted", zero_division=0)
        f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)

        results[name] = {
            "accuracy": acc, "precision": prec,
            "recall": rec, "f1": f1,
            "train_time": train_time, "pred_time": pred_time,
        }

        print(f"  Accuracy  : {acc:.4f}")
        print(f"  Precision : {prec:.4f}")
        print(f"  Recall    : {rec:.4f}")
        print(f"  F1 Score  : {f1:.4f}")
        print(f"  Pred time : {pred_time:.4f}s")
        print(f"\n  Classification Report:\n")
        # Use only labels present in test/pred to avoid mismatch
        present_labels = sorted(set(y_test) | set(y_pred))
        present_names = [target_encoder.classes_[i] for i in present_labels]
        print(
            classification_report(
                y_test, y_pred,
                labels=present_labels,
                target_names=present_names,
                zero_division=0,
            )
        )

        if f1 > best_f1:
            best_f1 = f1
            best_model = (name, model)

    return best_model, results


def save_artifacts(model, label_encoders, target_encoder, feature_cols, output_dir):
    """Save trained model and encoders."""
    banner("Saving Artifacts")
    os.makedirs(output_dir, exist_ok=True)

    model_path = os.path.join(output_dir, "saved_model.pkl")
    encoders_path = os.path.join(output_dir, "label_encoders.pkl")
    target_enc_path = os.path.join(output_dir, "target_encoder.pkl")
    features_path = os.path.join(output_dir, "feature_columns.pkl")

    joblib.dump(model, model_path)
    joblib.dump(label_encoders, encoders_path)
    joblib.dump(target_encoder, target_enc_path)
    joblib.dump(feature_cols, features_path)

    print(f"  Model         → {model_path}")
    print(f"  Encoders      → {encoders_path}")
    print(f"  Target encoder→ {target_enc_path}")
    print(f"  Feature cols  → {features_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Train IDS ML Model on UNSW-NB15 dataset"
    )
    parser.add_argument(
        "--dataset", type=str, required=True,
        help="Path to the UNSW-NB15 training CSV file"
    )
    parser.add_argument(
        "--output", type=str, default="./models",
        help="Directory to save trained model artifacts (default: ./models)"
    )
    parser.add_argument(
        "--test-size", type=float, default=0.2,
        help="Test set ratio (default: 0.2)"
    )
    parser.add_argument(
        "--sample", type=int, default=None,
        help="Sample N rows from dataset for faster training (optional)"
    )
    args = parser.parse_args()

    if not os.path.isfile(args.dataset):
        print(f"ERROR: Dataset not found at '{args.dataset}'")
        sys.exit(1)

    # Load
    df = load_dataset(args.dataset)

    # Optional sampling for quick iteration
    if args.sample and args.sample < len(df):
        banner(f"Sampling {args.sample:,} rows")
        df = df.sample(n=args.sample, random_state=42).reset_index(drop=True)

    # Preprocess
    X, y, label_encoders, target_encoder, feature_cols = preprocess(df)

    # Split
    banner("Splitting Dataset")

    # Filter out classes with fewer than 2 samples (can't stratify with 1)
    from collections import Counter
    class_counts = Counter(y)
    rare_classes = [cls for cls, count in class_counts.items() if count < 2]
    if rare_classes:
        mask = ~np.isin(y, rare_classes)
        rare_labels = [target_encoder.inverse_transform([c])[0] for c in rare_classes]
        print(f"  ⚠️  Filtering {len(rare_classes)} rare class(es) with <2 samples: {rare_labels}")
        X = X[mask]
        y = y[mask]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )
    print(f"  Train: {len(X_train):,}  |  Test: {len(X_test):,}")

    # Train & Evaluate
    (best_name, best_model), results = train_and_evaluate(
        X_train, X_test, y_train, y_test, target_encoder
    )

    banner(f"Best Model: {best_name}")
    print(f"  F1 Score: {results[best_name]['f1']:.4f}")

    # Save
    save_artifacts(best_model, label_encoders, target_encoder, feature_cols, args.output)

    banner("TRAINING COMPLETE ✅")


if __name__ == "__main__":
    main()
