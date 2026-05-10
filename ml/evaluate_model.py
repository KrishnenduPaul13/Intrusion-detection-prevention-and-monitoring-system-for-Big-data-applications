#!/usr/bin/env python3
"""
=============================================================
 Real-Time Intrusion Detection System — Model Evaluation
=============================================================
Evaluates the trained ML model on the UNSW-NB15 dataset and
generates detailed metrics, confusion matrix, and performance
benchmarks.

Usage:
    python evaluate_model.py --dataset /path/to/UNSW-NB15_1.csv \
                             --model-dir ./models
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
# The raw CSV (UNSW-NB15_1.csv) has NO headers.
# Official UNSW-NB15 column names (49 columns):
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

CATEGORICAL_COLS = ["proto", "service", "state"]
DROP_COLS = ["id", "srcip", "sport", "dstip", "dsport", "attack_cat", "label"]

# Attack categories in UNSW-NB15
ATTACK_CATEGORIES = [
    "Normal", "Fuzzers", "Analysis", "Backdoors", "DoS",
    "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms"
]


def banner(msg: str):
    """Print a formatted section banner."""
    print(f"\n{'='*60}")
    print(f"  {msg}")
    print(f"{'='*60}\n")


def load_artifacts(model_dir: str):
    """Load model and encoder artifacts."""
    model = joblib.load(os.path.join(model_dir, "saved_model.pkl"))
    label_encoders = joblib.load(os.path.join(model_dir, "label_encoders.pkl"))
    target_encoder = joblib.load(os.path.join(model_dir, "target_encoder.pkl"))
    feature_cols = joblib.load(os.path.join(model_dir, "feature_columns.pkl"))
    return model, label_encoders, target_encoder, feature_cols


def load_dataset(path: str) -> pd.DataFrame:
    """Load UNSW-NB15 dataset, auto-detecting whether headers exist."""
    banner("Loading Dataset")
    print(f"  Path: {path}")

    # Peek at the first line to check for headers
    with open(path, 'r', encoding='utf-8-sig') as f:
        first_line = f.readline().strip()

    # If the first field looks like an IP address, there are no headers
    first_field = first_line.split(',')[0].strip()
    has_headers = not any(c.isdigit() and '.' in first_field for c in first_field)

    if has_headers and first_field.isalpha():
        df = pd.read_csv(path, low_memory=False)
    else:
        df = pd.read_csv(path, header=None, names=UNSW_COLUMNS, low_memory=False)

    # Clean column names
    df.columns = df.columns.str.strip().str.replace('\ufeff', '')

    print(f"  Rows : {len(df):,}")
    print(f"  Cols : {len(df.columns)}")

    # Normalize attack_cat column
    if "attack_cat" in df.columns:
        df["attack_cat"] = df["attack_cat"].astype(str).str.strip()
        df.loc[df["attack_cat"].isin(["", "nan", "None", "0"]), "attack_cat"] = "Normal"
        if df["attack_cat"].nunique() <= 2:
            df.loc[df["label"] == 0, "attack_cat"] = "Normal"
            df.loc[df["label"] == 1, "attack_cat"] = "Attack"
        print(f"\n  Attack categories:\n{df['attack_cat'].value_counts()}\n")
    else:
        df["attack_cat"] = df["label"].apply(lambda x: "Normal" if x == 0 else "Attack")
        print(f"\n  Using binary label → attack_cat")

    return df


def preprocess(df: pd.DataFrame, label_encoders, target_encoder, feature_cols):
    """Preprocess dataset using saved encoders from training."""
    banner("Preprocessing")

    # Handle missing / infinite values
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # Encode categorical features using saved encoders
    for col_name in CATEGORICAL_COLS:
        if col_name in df.columns and col_name in label_encoders:
            le = label_encoders[col_name]
            df[col_name] = df[col_name].astype(str).apply(
                lambda x: le.transform([x])[0] if x in le.classes_ else 0
            )
            print(f"  Encoded '{col_name}' using saved encoder")

    # Encode any remaining object columns
    for col in feature_cols:
        if col in df.columns and df[col].dtype == 'object':
            if col in label_encoders:
                le = label_encoders[col]
                df[col] = df[col].astype(str).apply(
                    lambda x: le.transform([x])[0] if x in le.classes_ else 0
                )
            else:
                le = LabelEncoder()
                df[col] = le.fit_transform(df[col].astype(str))
            print(f"  Encoded '{col}'")

    # Encode target
    # Filter to only classes the target_encoder knows
    known_classes = set(target_encoder.classes_)
    mask = df["attack_cat"].isin(known_classes)
    if mask.sum() < len(df):
        unknown = df[~mask]["attack_cat"].unique()
        print(f"  ⚠️  Filtering {len(df) - mask.sum()} rows with unknown classes: {unknown}")
        df = df[mask]

    y = target_encoder.transform(df["attack_cat"])

    # Ensure all feature columns exist
    for col in feature_cols:
        if col not in df.columns:
            df[col] = 0

    X = df[feature_cols].values.astype(float)

    return X, y


def evaluate(model, X_test, y_test, target_encoder):
    """Run full evaluation suite."""
    banner("Running Predictions")
    t0 = time.time()
    y_pred = model.predict(X_test)
    pred_time = time.time() - t0

    num_samples = len(X_test)
    throughput = num_samples / pred_time if pred_time > 0 else 0
    latency_per_sample = (pred_time / num_samples) * 1000 if num_samples > 0 else 0

    # ── Classification Metrics ──
    banner("Classification Metrics")
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
    rec = recall_score(y_test, y_pred, average="weighted", zero_division=0)
    f1 = f1_score(y_test, y_pred, average="weighted", zero_division=0)

    print(f"  Accuracy  : {acc:.4f}")
    print(f"  Precision : {prec:.4f}")
    print(f"  Recall    : {rec:.4f}")
    print(f"  F1 Score  : {f1:.4f}")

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

    # ── Confusion Matrix ──
    banner("Confusion Matrix")
    cm = confusion_matrix(y_test, y_pred, labels=present_labels)
    classes = present_names

    header = "          " + "  ".join(f"{c:>8}" for c in classes)
    print(header)
    print("          " + "-" * (len(classes) * 10))
    for i, row in enumerate(cm):
        row_str = "  ".join(f"{v:>8}" for v in row)
        print(f"  {classes[i]:>6} | {row_str}")

    # ── Per-Class Metrics ──
    banner("Per-Class Metrics")
    prec_per = precision_score(y_test, y_pred, labels=present_labels, average=None, zero_division=0)
    rec_per = recall_score(y_test, y_pred, labels=present_labels, average=None, zero_division=0)
    f1_per = f1_score(y_test, y_pred, labels=present_labels, average=None, zero_division=0)

    print(f"  {'Class':>8}  {'Precision':>10}  {'Recall':>10}  {'F1':>10}  {'Support':>10}")
    print(f"  {'-'*52}")
    for i, cls in enumerate(classes):
        support = np.sum(y_test == present_labels[i])
        print(f"  {cls:>8}  {prec_per[i]:>10.4f}  {rec_per[i]:>10.4f}  {f1_per[i]:>10.4f}  {support:>10}")

    # ── System Performance Metrics ──
    banner("System Performance Metrics")
    print(f"  Total samples     : {num_samples:,}")
    print(f"  Prediction time   : {pred_time:.4f}s")
    print(f"  Throughput         : {throughput:,.0f} samples/sec")
    print(f"  Latency/sample    : {latency_per_sample:.4f}ms")

    return {
        "accuracy": acc, "precision": prec, "recall": rec, "f1": f1,
        "throughput": throughput, "latency_ms": latency_per_sample,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate trained IDS ML model on UNSW-NB15"
    )
    parser.add_argument(
        "--dataset", type=str, required=True,
        help="Path to the UNSW-NB15 CSV file"
    )
    parser.add_argument(
        "--model-dir", type=str, default="./models",
        help="Directory containing saved model artifacts"
    )
    parser.add_argument(
        "--sample", type=int, default=None,
        help="Sample N rows for faster evaluation"
    )
    args = parser.parse_args()

    if not os.path.isfile(args.dataset):
        print(f"ERROR: Dataset not found at '{args.dataset}'")
        sys.exit(1)

    # Load artifacts
    banner("Loading Model Artifacts")
    model, label_encoders, target_encoder, feature_cols = load_artifacts(args.model_dir)
    print(f"  Model loaded from: {args.model_dir}")
    print(f"  Target classes: {list(target_encoder.classes_)}")
    print(f"  Feature columns: {len(feature_cols)}")

    # Load & preprocess dataset
    df = load_dataset(args.dataset)

    # Optional sampling
    if args.sample and args.sample < len(df):
        banner(f"Sampling {args.sample:,} rows")
        df = df.sample(n=args.sample, random_state=42).reset_index(drop=True)

    # Preprocess using saved encoders
    X, y = preprocess(df, label_encoders, target_encoder, feature_cols)

    # Split to get test set
    _, X_test, _, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Evaluate
    metrics = evaluate(model, X_test, y_test, target_encoder)

    banner("EVALUATION COMPLETE ✅")


if __name__ == "__main__":
    main()
