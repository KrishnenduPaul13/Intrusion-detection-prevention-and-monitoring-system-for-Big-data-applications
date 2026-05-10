#!/usr/bin/env python3
"""
=============================================================
 Real-Time IDS — Standalone Processor (UNSW-NB15)
=============================================================
Runs the full IDS pipeline WITHOUT requiring Kafka or Spark.
Reads the UNSW-NB15 dataset, runs ML predictions, saves to
Supabase, and triggers alerts — all in one script.

Usage:
    export SUPABASE_URL=https://your-project.supabase.co
    export SUPABASE_KEY=your-anon-key
    python standalone_processor.py --dataset '/path/to/UNSW_NB15_training-set.csv' \
                                   --model-dir ../ml/models \
                                   --limit 500
=============================================================
"""

import os
import sys
import time
import argparse
import warnings
import random
import numpy as np
import pandas as pd
import joblib
import requests as http_requests

warnings.filterwarnings("ignore")

# ──────────────────────────────────────────────
#  Config
# ──────────────────────────────────────────────
HDFS_BASE = os.environ.get("HDFS_OUTPUT", "hdfs://localhost:9000/ids_logs")
LOCAL_OUTPUT = os.environ.get("LOCAL_OUTPUT", os.path.join(os.path.dirname(__file__), "..", "output", "ids_logs"))
USE_LOCAL = os.environ.get("USE_LOCAL_STORAGE", "false").lower() == "true"
BACKEND_URL = os.environ.get("BACKEND_URL", "http://localhost:5000")

CATEGORICAL_COLS = ["proto", "service", "state"]
DROP_COLS = ["id", "srcip", "sport", "dstip", "dsport", "attack_cat", "label"]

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

SEVERITY_MAP = {
    "DoS": "CRITICAL", "Exploits": "CRITICAL", "Backdoors": "CRITICAL",
    "Shellcode": "HIGH", "Worms": "HIGH", "Reconnaissance": "HIGH",
    "Generic": "MEDIUM", "Fuzzers": "MEDIUM", "Analysis": "LOW",
}

ACTION_MAP = {
    "DoS": "BLOCK_IP", "Exploits": "BLOCK_IP", "Backdoors": "BLOCK_IP",
    "Shellcode": "BLOCK_IP", "Worms": "BLOCK_IP",
    "Reconnaissance": "THROTTLE_CONNECTION", "Generic": "THROTTLE_CONNECTION",
    "Fuzzers": "THROTTLE_CONNECTION", "Analysis": "THROTTLE_CONNECTION",
}

SIMULATED_IPS = [f"192.168.1.{i}" for i in range(1, 51)] + [f"10.0.0.{i}" for i in range(1, 21)]


def banner(msg):
    print(f"\n{'='*60}")
    print(f"  {msg}")
    print(f"{'='*60}\n")

def _detect_hdfs():
    """Check if HDFS is reachable."""
    if USE_LOCAL:
        return False
    try:
        import subprocess
        result = subprocess.run(
            ["hdfs", "dfs", "-test", "-d", "/"],
            capture_output=True, timeout=5,
        )
        return result.returncode == 0
    except Exception:
        return False


HDFS_AVAILABLE = _detect_hdfs()


def save_to_storage(records, folder_name, filename):
    """Save records as JSON to HDFS or local filesystem."""
    import json
    data = []
    for r in records:
        clean_r = {}
        for k, v in r.items():
            if hasattr(v, "item"):
                clean_r[k] = v.item()
            elif isinstance(v, (str, int, float, bool, type(None))):
                clean_r[k] = v
            else:
                clean_r[k] = str(v)
        data.append(clean_r)

    json_str = json.dumps(data, indent=2)

    if HDFS_AVAILABLE:
        # Write to HDFS
        import subprocess
        hdfs_path = f"{HDFS_BASE}/{folder_name}/{filename}"
        proc = subprocess.run(
            ["hdfs", "dfs", "-put", "-f", "-", hdfs_path],
            input=json_str.encode(), capture_output=True, timeout=10,
        )
        if proc.returncode == 0:
            print(f"  💾 Saved {len(data)} records → HDFS {hdfs_path}")
        else:
            print(f"  ⚠️  HDFS write error: {proc.stderr.decode().strip()}")
            _save_local(json_str, folder_name, filename, len(data))
    else:
        _save_local(json_str, folder_name, filename, len(data))


def _save_local(json_str, folder_name, filename, count):
    """Fallback: save to local filesystem."""
    local_dir = os.path.join(LOCAL_OUTPUT, folder_name)
    os.makedirs(local_dir, exist_ok=True)
    filepath = os.path.join(local_dir, filename)
    with open(filepath, "w") as f:
        f.write(json_str)
    print(f"  💾 Saved {count} records → {filepath}")


def notify_backend(alert):
    try:
        http_requests.post(f"{BACKEND_URL}/api/alerts/new", json=alert, timeout=2)
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Standalone IDS Processor (no Kafka/Spark)")
    parser.add_argument("--dataset", type=str, required=True)
    parser.add_argument("--model-dir", type=str, default="../ml/models")
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--delay", type=float, default=0.05)
    parser.add_argument("--batch-size", type=int, default=50)
    args = parser.parse_args()

    banner("Standalone IDS Processor (UNSW-NB15)")
    print(f"  Dataset   : {args.dataset}")
    print(f"  Model     : {args.model_dir}")
    print(f"  Limit     : {args.limit}")
    print(f"  Storage   : {'HDFS (' + HDFS_BASE + ')' if HDFS_AVAILABLE else 'Local (' + LOCAL_OUTPUT + ')'}")
    print(f"  Backend   : {BACKEND_URL}")

    # Load model
    banner("Loading ML Model")
    model = joblib.load(os.path.join(args.model_dir, "saved_model.pkl"))
    label_encoders = joblib.load(os.path.join(args.model_dir, "label_encoders.pkl"))
    target_encoder = joblib.load(os.path.join(args.model_dir, "target_encoder.pkl"))
    feature_cols = joblib.load(os.path.join(args.model_dir, "feature_columns.pkl"))
    print(f"  ✅ Model loaded — classes: {list(target_encoder.classes_)}")

    # Load dataset
    banner("Loading Dataset")
    with open(args.dataset, 'r', encoding='utf-8-sig') as f:
        first_field = f.readline().strip().split(',')[0].strip()

    if '.' in first_field and any(c.isdigit() for c in first_field):
        print("  Detected: raw CSV without headers → applying UNSW-NB15 column names")
        df = pd.read_csv(args.dataset, header=None, names=UNSW_COLUMNS, low_memory=False)
    else:
        df = pd.read_csv(args.dataset, low_memory=False)
    df.columns = df.columns.str.strip().str.replace('\ufeff', '')

    if "attack_cat" in df.columns:
        df["attack_cat"] = df["attack_cat"].astype(str).str.strip()
        df.loc[df["attack_cat"].isin(["", "nan", "None", "0"]), "attack_cat"] = "Normal"

    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True).head(args.limit)
    print(f"  ✅ {len(df)} records loaded")

    # Process in batches
    banner("Processing")
    total_attacks = 0
    total_normal = 0
    start_time = time.time()

    for batch_start in range(0, len(df), args.batch_size):
        batch = df.iloc[batch_start:batch_start + args.batch_size].copy()
        batch_num = batch_start // args.batch_size

        # Encode features
        feature_df = batch.copy()
        for col_name in label_encoders:
            if col_name in feature_df.columns:
                le = label_encoders[col_name]
                feature_df[col_name] = feature_df[col_name].astype(str).apply(
                    lambda x: le.transform([x])[0] if x in le.classes_ else 0
                )

        X = feature_df[feature_cols].fillna(0).values.astype(float)

        # Predict
        predictions = model.predict(X)
        prediction_labels = target_encoder.inverse_transform(predictions)
        batch["prediction"] = prediction_labels

        # Add metadata
        batch["source_ip"] = [random.choice(SIMULATED_IPS) for _ in range(len(batch))]
        batch["dest_ip"] = [random.choice(SIMULATED_IPS) for _ in range(len(batch))]
        batch["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        batch["packet_id"] = [f"PKT-{batch_start+i:08d}" for i in range(len(batch))]

        attacks = batch[batch["prediction"] != "Normal"]
        normal = batch[batch["prediction"] == "Normal"]
        total_attacks += len(attacks)
        total_normal += len(normal)

        print(f"  Batch {batch_num:>3} | {len(batch):>3} records | Normal: {len(normal):>3} | Attacks: {len(attacks):>3}", end="")
        if len(attacks) > 0:
            types = attacks["prediction"].value_counts().to_dict()
            print(f" | {types}")
        else:
            print()

        # Save traffic logs to Supabase
        traffic_records = []
        for _, row in batch.iterrows():
            traffic_records.append({
                "packet_id": row.get("packet_id"),
                "source_ip": row.get("source_ip"),
                "dest_ip": row.get("dest_ip"),
                "protocol_type": str(row.get("proto", "")),
                "service": str(row.get("service", "")),
                "flag": str(row.get("state", "")),
                "prediction": row.get("prediction", "Normal"),
                "attack_category": row.get("attack_cat", "Normal"),
                "label": str(row.get("label", "")),
                "duration": float(row.get("dur", 0)),
                "src_bytes": float(row.get("sbytes", 0)),
                "dst_bytes": float(row.get("dbytes", 0)),
                "timestamp": row.get("timestamp"),
            })
        save_to_storage(traffic_records, "traffic_logs", f"batch_{batch_num}.json")

        # Process attacks
        for _, row in attacks.iterrows():
            attack_type = row["prediction"]
            alert = {
                "alert_id": f"ALT-{int(time.time()*1000)}",
                "attack_type": attack_type,
                "source_ip": row.get("source_ip", "unknown"),
                "dest_ip": row.get("dest_ip", "unknown"),
                "packet_id": row.get("packet_id", "unknown"),
                "timestamp": row.get("timestamp", ""),
                "detected_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "severity": SEVERITY_MAP.get(attack_type, "MEDIUM"),
                "action": ACTION_MAP.get(attack_type, "MONITOR"),
                "status": "ACTIVE",
                "protocol": str(row.get("proto", "")),
                "service": str(row.get("service", "")),
                "src_bytes": float(row.get("sbytes", 0)),
                "dst_bytes": float(row.get("dbytes", 0)),
                "description": f"{SEVERITY_MAP.get(attack_type, 'MEDIUM')} severity {attack_type} attack from {row.get('source_ip', 'unknown')}",
            }
            save_to_storage([alert], "alerts", f"alert_{alert['alert_id']}.json")
            save_to_storage([{
                "packet_id": row.get("packet_id"),
                "source_ip": row.get("source_ip"),
                "dest_ip": row.get("dest_ip"),
                "attack_type": attack_type,
                "prediction": attack_type,
                "severity": SEVERITY_MAP.get(attack_type, "MEDIUM"),
                "protocol_type": str(row.get("proto", "")),
                "service": str(row.get("service", "")),
                "duration": float(row.get("dur", 0)),
                "src_bytes": float(row.get("sbytes", 0)),
                "dst_bytes": float(row.get("dbytes", 0)),
                "timestamp": row.get("timestamp"),
            }], "attack_logs", f"attack_{alert['alert_id']}.json")
            notify_backend(alert)
            print(f"    🚨 {alert['severity']:>8} | {attack_type:>15} | {alert['source_ip']} → {alert['action']}")

        time.sleep(args.delay * len(batch))

    elapsed = time.time() - start_time
    banner("Processing Complete ✅")
    print(f"  Total processed : {total_attacks + total_normal:,}")
    print(f"  Attacks detected: {total_attacks:,}")
    print(f"  Normal traffic  : {total_normal:,}")
    print(f"  Elapsed time    : {elapsed:.2f}s")
    if elapsed > 0:
        print(f"  Throughput      : {(total_attacks+total_normal)/elapsed:.0f} records/sec")


if __name__ == "__main__":
    main()
