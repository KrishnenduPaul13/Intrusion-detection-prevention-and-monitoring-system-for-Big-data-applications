#!/usr/bin/env python3
"""
=============================================================
 Real-Time IDS — Kafka Network Traffic Simulator / Producer
=============================================================
Reads the UNSW-NB15 dataset and streams rows as JSON messages
to the Kafka topic 'network_logs' to simulate live traffic.

Usage:
    python producer.py --dataset '/path/to/UNSW_NB15_training-set.csv'
=============================================================
"""

import os
import sys
import json
import time
import argparse
import random
import warnings
import pandas as pd
from kafka import KafkaProducer

warnings.filterwarnings("ignore")

# ──────────────────────────────────────────────
#  Configuration
# ──────────────────────────────────────────────
KAFKA_BROKER = os.environ.get("KAFKA_BROKER", "localhost:9092")
KAFKA_TOPIC = "network_logs"
SEND_DELAY = 0.1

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

SIMULATED_IPS = [
    f"192.168.1.{i}" for i in range(1, 51)
] + [
    f"10.0.0.{i}" for i in range(1, 21)
] + [
    f"172.16.0.{i}" for i in range(1, 11)
]


def create_producer():
    """Create and return a KafkaProducer instance."""
    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BROKER,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            acks="all",
            retries=3,
        )
        print(f"  ✅ Connected to Kafka broker: {KAFKA_BROKER}")
        return producer
    except Exception as e:
        print(f"  ❌ Failed to connect to Kafka: {e}")
        print(f"     Make sure Kafka is running at {KAFKA_BROKER}")
        sys.exit(1)


def simulate_traffic(dataset_path: str, limit: int = None, shuffle: bool = True):
    """Load UNSW-NB15 dataset and stream to Kafka."""
    print(f"\n{'='*60}")
    print(f"  Network Traffic Simulator (UNSW-NB15)")
    print(f"{'='*60}\n")
    print(f"  Dataset : {dataset_path}")
    print(f"  Broker  : {KAFKA_BROKER}")
    print(f"  Topic   : {KAFKA_TOPIC}")
    print(f"  Delay   : {SEND_DELAY}s\n")

    # Load dataset — auto-detect headers
    with open(dataset_path, 'r', encoding='utf-8-sig') as f:
        first_field = f.readline().strip().split(',')[0].strip()

    if '.' in first_field and any(c.isdigit() for c in first_field):
        print("  Detected: raw CSV without headers → applying UNSW-NB15 column names")
        df = pd.read_csv(dataset_path, header=None, names=UNSW_COLUMNS, low_memory=False)
    else:
        df = pd.read_csv(dataset_path, low_memory=False)
    df.columns = df.columns.str.strip().str.replace('\ufeff', '')

    # Normalize attack_cat
    if "attack_cat" in df.columns:
        df["attack_cat"] = df["attack_cat"].astype(str).str.strip()
        df.loc[df["attack_cat"].isin(["", "nan", "None", "0"]), "attack_cat"] = "Normal"

    if limit:
        df = df.head(limit)

    if shuffle:
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)

    print(f"  Total records: {len(df):,}")
    print(f"  Starting simulation...\n")

    producer = create_producer()

    sent = 0
    attacks = 0
    start_time = time.time()

    try:
        for idx, row in df.iterrows():
            record = {}
            for key, val in row.items():
                if hasattr(val, "item"):
                    record[key] = val.item()
                elif pd.isna(val):
                    record[key] = 0
                else:
                    record[key] = val

            # Add simulated metadata
            record["source_ip"] = random.choice(SIMULATED_IPS)
            record["dest_ip"] = random.choice(SIMULATED_IPS)
            record["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            record["packet_id"] = f"PKT-{idx:08d}"

            producer.send(KAFKA_TOPIC, value=record)
            sent += 1

            is_attack = record.get("attack_cat", "Normal") != "Normal" or record.get("label", 0) == 1
            if is_attack:
                attacks += 1

            if sent % 100 == 0:
                elapsed = time.time() - start_time
                rate = sent / elapsed if elapsed > 0 else 0
                status = "🔴 ATTACK" if is_attack else "🟢 Normal"
                print(
                    f"  [{sent:>8,}/{len(df):,}]  "
                    f"{status}  "
                    f"IP: {record['source_ip']:>15}  "
                    f"Type: {str(record.get('attack_cat', 'N/A')):>15}  "
                    f"Rate: {rate:.1f} msg/s"
                )

            time.sleep(SEND_DELAY)

    except KeyboardInterrupt:
        print(f"\n  ⚠️  Simulation interrupted by user")
    finally:
        producer.flush()
        producer.close()
        elapsed = time.time() - start_time
        print(f"\n{'='*60}")
        print(f"  Simulation Complete")
        print(f"{'='*60}")
        print(f"  Messages sent : {sent:,}")
        print(f"  Attacks sent  : {attacks:,}")
        print(f"  Normal sent   : {sent - attacks:,}")
        print(f"  Elapsed time  : {elapsed:.2f}s")
        if elapsed > 0:
            print(f"  Avg rate      : {sent / elapsed:.1f} msg/s")


def main():
    parser = argparse.ArgumentParser(
        description="Simulate network traffic by streaming UNSW-NB15 dataset to Kafka"
    )
    parser.add_argument("--dataset", type=str, required=True, help="Path to CSV file")
    parser.add_argument("--limit", type=int, default=None, help="Limit records")
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between msgs")
    parser.add_argument("--broker", type=str, default=None, help="Kafka broker")
    parser.add_argument("--no-shuffle", action="store_true")
    args = parser.parse_args()

    global SEND_DELAY, KAFKA_BROKER
    SEND_DELAY = args.delay
    if args.broker:
        KAFKA_BROKER = args.broker

    if not os.path.isfile(args.dataset):
        print(f"ERROR: Dataset not found at '{args.dataset}'")
        sys.exit(1)

    simulate_traffic(args.dataset, limit=args.limit, shuffle=not args.no_shuffle)


if __name__ == "__main__":
    main()
