#!/usr/bin/env python3
"""
=============================================================
 Real-Time IDS — Spark Structured Streaming Detection Engine
=============================================================
Reads network traffic logs from Kafka, applies the trained ML
model for intrusion detection, and writes results to Supabase
and local storage / HDFS.

Usage:
    spark-submit --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.4.0 \
                 streaming_detection.py
=============================================================
"""

import os
import sys
import json
import warnings
import numpy as np
import pandas as pd
import joblib
from datetime import datetime

from pyspark.sql import SparkSession
from pyspark.sql.functions import col, from_json
from pyspark.sql.types import (
    StructType, StructField, StringType, DoubleType, IntegerType, LongType
)

warnings.filterwarnings("ignore")

# ──────────────────────────────────────────────
#  Configuration
# ──────────────────────────────────────────────
KAFKA_BROKER = os.environ.get("KAFKA_BROKER", "localhost:9092")
KAFKA_TOPIC = "network_logs"
MODEL_DIR = os.environ.get("MODEL_DIR", os.path.join(os.path.dirname(__file__), "..", "ml", "models"))
HDFS_OUTPUT = os.environ.get("HDFS_OUTPUT", "hdfs://localhost:9000/ids_logs")
CHECKPOINT_DIR = os.environ.get("CHECKPOINT_DIR", os.path.join(os.getenv("TEMP", "C:/tmp"), "ids_checkpoint"))

# Supabase config
SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")

# Use local filesystem if HDFS is not available
USE_LOCAL_STORAGE = os.environ.get("USE_LOCAL_STORAGE", "true").lower() == "true"
LOCAL_OUTPUT = os.path.join(os.path.dirname(__file__), "..", "output", "ids_logs")

# ──────────────────────────────────────────────
#  UNSW-NB15 columns & categories
# ──────────────────────────────────────────────
CATEGORICAL_COLS = ["proto", "service", "state"]
DROP_COLS = ["id", "attack_cat", "label"]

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

# Schema for incoming Kafka JSON messages (UNSW-NB15 fields)
TRAFFIC_SCHEMA = StructType([
    StructField("srcip", StringType(), True),
    StructField("sport", IntegerType(), True),
    StructField("dstip", StringType(), True),
    StructField("dsport", IntegerType(), True),
    StructField("proto", StringType(), True),
    StructField("state", StringType(), True),
    StructField("dur", DoubleType(), True),
    StructField("sbytes", DoubleType(), True),
    StructField("dbytes", DoubleType(), True),
    StructField("sttl", IntegerType(), True),
    StructField("dttl", IntegerType(), True),
    StructField("sloss", IntegerType(), True),
    StructField("dloss", IntegerType(), True),
    StructField("service", StringType(), True),
    StructField("sload", DoubleType(), True),
    StructField("dload", DoubleType(), True),
    StructField("spkts", IntegerType(), True),
    StructField("dpkts", IntegerType(), True),
    StructField("swin", IntegerType(), True),
    StructField("dwin", IntegerType(), True),
    StructField("stcpb", LongType(), True),
    StructField("dtcpb", LongType(), True),
    StructField("smeansz", DoubleType(), True),
    StructField("dmeansz", DoubleType(), True),
    StructField("trans_depth", IntegerType(), True),
    StructField("res_bdy_len", IntegerType(), True),
    StructField("sjit", DoubleType(), True),
    StructField("djit", DoubleType(), True),
    StructField("stime", LongType(), True),
    StructField("ltime", LongType(), True),
    StructField("sintpkt", DoubleType(), True),
    StructField("dintpkt", DoubleType(), True),
    StructField("tcprtt", DoubleType(), True),
    StructField("synack", DoubleType(), True),
    StructField("ackdat", DoubleType(), True),
    StructField("is_sm_ips_ports", IntegerType(), True),
    StructField("ct_state_ttl", IntegerType(), True),
    StructField("ct_flw_http_mthd", IntegerType(), True),
    StructField("is_ftp_login", IntegerType(), True),
    StructField("ct_ftp_cmd", IntegerType(), True),
    StructField("ct_srv_src", IntegerType(), True),
    StructField("ct_srv_dst", IntegerType(), True),
    StructField("ct_dst_ltm", IntegerType(), True),
    StructField("ct_src_ltm", IntegerType(), True),
    StructField("ct_src_dport_ltm", IntegerType(), True),
    StructField("ct_dst_sport_ltm", IntegerType(), True),
    StructField("ct_dst_src_ltm", IntegerType(), True),
    StructField("attack_cat", StringType(), True),
    StructField("label", IntegerType(), True),
    # Simulated metadata added by the Kafka producer
    StructField("source_ip", StringType(), True),
    StructField("dest_ip", StringType(), True),
    StructField("timestamp", StringType(), True),
    StructField("packet_id", StringType(), True),
])


def load_ml_artifacts():
    """Load the trained ML model and encoders."""
    print(f"\n  Loading ML model from: {MODEL_DIR}")
    model = joblib.load(os.path.join(MODEL_DIR, "saved_model.pkl"))
    label_encoders = joblib.load(os.path.join(MODEL_DIR, "label_encoders.pkl"))
    target_encoder = joblib.load(os.path.join(MODEL_DIR, "target_encoder.pkl"))
    feature_cols = joblib.load(os.path.join(MODEL_DIR, "feature_columns.pkl"))
    print(f"  ✅ Model loaded successfully")
    print(f"  Target classes: {list(target_encoder.classes_)}")
    return model, label_encoders, target_encoder, feature_cols


def save_to_supabase(records, table_name):
    """Save records to Supabase table."""
    if not SUPABASE_URL or not SUPABASE_KEY:
        return
    try:
        from supabase import create_client
        client = create_client(SUPABASE_URL, SUPABASE_KEY)
        if records:
            # Clean records for Supabase
            clean = []
            for r in records:
                clean_r = {}
                for k, v in r.items():
                    if hasattr(v, "item"):  # numpy types
                        clean_r[k] = v.item()
                    elif isinstance(v, (str, int, float, bool, type(None))):
                        clean_r[k] = v
                    else:
                        clean_r[k] = str(v)
                clean.append(clean_r)
            client.table(table_name).insert(clean).execute()
    except Exception as e:
        print(f"  ⚠️  Supabase write error ({table_name}): {e}")


def process_batch(batch_df, batch_id, model, label_encoders, target_encoder, feature_cols):
    """
    Process each micro-batch:
    1. Convert Spark DF → Pandas
    2. Encode features
    3. Run ML prediction
    4. Save results to Supabase and storage
    5. Trigger alerts for attacks
    """
    if batch_df.count() == 0:
        return

    print(f"\n{'─'*50}")
    print(f"  Processing batch {batch_id} ({batch_df.count()} records)")
    print(f"{'─'*50}")

    # Convert to Pandas
    pdf = batch_df.toPandas()

    # Prepare features for prediction
    feature_df = pdf.copy()

    # Handle missing / infinite values
    feature_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    feature_df.fillna(0, inplace=True)

    # Encode categorical features
    for col_name in CATEGORICAL_COLS:
        if col_name in feature_df.columns and col_name in label_encoders:
            le = label_encoders[col_name]
            feature_df[col_name] = feature_df[col_name].astype(str).apply(
                lambda x: le.transform([x])[0] if x in le.classes_ else 0
            )

    # Encode any remaining object columns that are in feature_cols
    for col_name in feature_cols:
        if col_name in feature_df.columns and feature_df[col_name].dtype == 'object':
            if col_name in label_encoders:
                le = label_encoders[col_name]
                feature_df[col_name] = feature_df[col_name].astype(str).apply(
                    lambda x: le.transform([x])[0] if x in le.classes_ else 0
                )
            else:
                feature_df[col_name] = 0

    # Ensure all feature columns exist
    for c in feature_cols:
        if c not in feature_df.columns:
            feature_df[c] = 0

    X = feature_df[feature_cols].fillna(0).values.astype(float)

    # Run ML prediction
    predictions = model.predict(X)
    prediction_labels = target_encoder.inverse_transform(predictions)
    pdf["prediction"] = prediction_labels

    # Separate normal and attack traffic
    attacks = pdf[pdf["prediction"] != "Normal"]
    normal = pdf[pdf["prediction"] == "Normal"]

    print(f"  Normal : {len(normal)}")
    print(f"  Attacks: {len(attacks)}")

    if len(attacks) > 0:
        print(f"  Attack types: {attacks['prediction'].value_counts().to_dict()}")

    # Save traffic logs to Supabase
    traffic_records = []
    for _, row in pdf.iterrows():
        traffic_records.append({
            "packet_id": row.get("packet_id"),
            "source_ip": row.get("source_ip"),
            "dest_ip": row.get("dest_ip"),
            "protocol_type": str(row.get("proto", "")),
            "service": str(row.get("service", "")),
            "flag": str(row.get("state", "")),
            "prediction": row.get("prediction", "Normal"),
            "attack_category": row.get("attack_cat"),
            "label": str(row.get("label", "")),
            "duration": float(row.get("dur", 0)),
            "src_bytes": float(row.get("sbytes", 0)),
            "dst_bytes": float(row.get("dbytes", 0)),
            "timestamp": row.get("timestamp"),
        })
    save_to_supabase(traffic_records, "traffic_logs")

    if len(attacks) > 0:
        # Try to use the alert system module
        try:
            # Add alerts dir to path
            alerts_dir = os.path.join(os.path.dirname(__file__), "..", "alerts")
            if alerts_dir not in sys.path:
                sys.path.insert(0, alerts_dir)
            from alert_system import process_alerts
            attack_records = attacks.to_dict("records")
            process_alerts(attack_records)
        except ImportError:
            # Inline alert processing if module not found
            for _, row in attacks.iterrows():
                attack_type = row.get("prediction", "unknown")
                alert = {
                    "alert_id": f"ALT-{int(datetime.now().timestamp()*1000)}",
                    "attack_type": attack_type,
                    "source_ip": row.get("source_ip", "unknown"),
                    "dest_ip": row.get("dest_ip", "unknown"),
                    "timestamp": row.get("timestamp", datetime.now().isoformat()),
                    "packet_id": row.get("packet_id", "unknown"),
                    "severity": SEVERITY_MAP.get(attack_type, "MEDIUM"),
                    "action": ACTION_MAP.get(attack_type, "MONITOR"),
                    "status": "ACTIVE",
                }
                save_to_supabase([alert], "alerts")
                print(f"  🚨 ALERT: {alert['attack_type']} from {alert['source_ip']} → {alert['action']}")

    # Save to local storage / HDFS
    try:
        if USE_LOCAL_STORAGE:
            output_path = LOCAL_OUTPUT
            os.makedirs(output_path, exist_ok=True)
            output_file = os.path.join(output_path, f"batch_{batch_id}.json")
            pdf.to_json(output_file, orient="records", lines=True)
            print(f"  💾 Saved to: {output_file}")
        else:
            spark = SparkSession.builder.getOrCreate()
            spark_df = spark.createDataFrame(pdf.astype(str))
            spark_df.write.mode("append").json(f"{HDFS_OUTPUT}/batch_{batch_id}")
            print(f"  💾 Saved to HDFS: {HDFS_OUTPUT}/batch_{batch_id}")
    except Exception as e:
        print(f"  ⚠️  Storage write error: {e}")


def main():
    """Main entry point for Spark Streaming detection engine."""
    print(f"\n{'='*60}")
    print(f"  Real-Time IDS — Spark Streaming Detection Engine")
    print(f"{'='*60}")
    print(f"  Kafka Broker : {KAFKA_BROKER}")
    print(f"  Kafka Topic  : {KAFKA_TOPIC}")
    print(f"  Model Dir    : {MODEL_DIR}")
    print(f"  Storage      : {'Local' if USE_LOCAL_STORAGE else 'HDFS'}")
    print(f"  Supabase     : {'Configured' if SUPABASE_URL else 'Not configured'}")

    # Load ML artifacts
    model, label_encoders, target_encoder, feature_cols = load_ml_artifacts()

    # Create Spark Session
    spark = SparkSession.builder \
        .appName("RealTimeIDS") \
        .config("spark.sql.streaming.checkpointLocation", CHECKPOINT_DIR) \
        .config("spark.jars.packages", "org.apache.spark:spark-sql-kafka-0-10_2.12:3.4.0") \
        .getOrCreate()

    spark.sparkContext.setLogLevel("WARN")
    print(f"  ✅ SparkSession created")

    # Read from Kafka
    kafka_df = spark.readStream \
        .format("kafka") \
        .option("kafka.bootstrap.servers", KAFKA_BROKER) \
        .option("subscribe", KAFKA_TOPIC) \
        .option("startingOffsets", "latest") \
        .option("failOnDataLoss", "false") \
        .load()

    # Parse JSON messages
    parsed_df = kafka_df \
        .selectExpr("CAST(value AS STRING) as json_str") \
        .select(from_json(col("json_str"), TRAFFIC_SCHEMA).alias("data")) \
        .select("data.*")

    print(f"  ✅ Kafka stream connected")
    print(f"  🔄 Waiting for data...\n")

    # Process micro-batches
    query = parsed_df.writeStream \
        .foreachBatch(
            lambda df, batch_id: process_batch(
                df, batch_id, model, label_encoders, target_encoder, feature_cols
            )
        ) \
        .outputMode("append") \
        .option("checkpointLocation", CHECKPOINT_DIR) \
        .trigger(processingTime="5 seconds") \
        .start()

    query.awaitTermination()


if __name__ == "__main__":
    main()
