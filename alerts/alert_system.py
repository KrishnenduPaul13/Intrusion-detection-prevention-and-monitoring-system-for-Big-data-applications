#!/usr/bin/env python3
"""
=============================================================
 Real-Time IDS — Alert & Prevention System (Supabase)
=============================================================
Processes attack detections and triggers alerts, logs events,
saves to Supabase (PostgreSQL), and simulates firewall actions.

Usage:
    Imported by the Spark streaming engine, or run standalone:
    python alert_system.py
=============================================================
"""

import os
import json
import logging
import time
import requests as http_requests
from datetime import datetime
from typing import List, Dict

# ──────────────────────────────────────────────
#  Configuration
# ──────────────────────────────────────────────
SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")
ALERTS_LOG_FILE = os.path.join(os.path.dirname(__file__), "alerts.log")
BACKEND_URL = os.environ.get("BACKEND_URL", "http://localhost:5000")

# Severity mapping
SEVERITY_MAP = {
    "u2r": "CRITICAL",
    "r2l": "HIGH",
    "dos": "MEDIUM",
    "probe": "LOW",
}

# Firewall action mapping
ACTION_MAP = {
    "u2r": "BLOCK_IP",
    "r2l": "BLOCK_IP",
    "dos": "THROTTLE_CONNECTION",
    "probe": "THROTTLE_CONNECTION",
}

# ──────────────────────────────────────────────
#  Logging Setup
# ──────────────────────────────────────────────
os.makedirs(os.path.dirname(ALERTS_LOG_FILE) if os.path.dirname(ALERTS_LOG_FILE) else ".", exist_ok=True)

logger = logging.getLogger("IDS_ALERT")
logger.setLevel(logging.INFO)

# File handler
fh = logging.FileHandler(ALERTS_LOG_FILE)
fh.setLevel(logging.INFO)
fh.setFormatter(logging.Formatter(
    "%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
))
logger.addHandler(fh)

# Console handler
ch = logging.StreamHandler()
ch.setLevel(logging.WARNING)
ch.setFormatter(logging.Formatter(
    "  🚨 %(message)s"
))
logger.addHandler(ch)


def get_supabase_client():
    """Get Supabase client (lazy init)."""
    try:
        from supabase import create_client
        if SUPABASE_URL and SUPABASE_KEY:
            return create_client(SUPABASE_URL, SUPABASE_KEY)
    except ImportError:
        pass
    return None


def save_alert_to_supabase(alert: Dict):
    """Save a single alert record to Supabase."""
    client = get_supabase_client()
    if client:
        try:
            # Remove any non-serializable fields
            clean_alert = {k: v for k, v in alert.items() if isinstance(v, (str, int, float, bool, type(None)))}
            client.table("alerts").insert(clean_alert).execute()
        except Exception as e:
            logger.error(f"Supabase save failed: {e}")
    else:
        logger.info(f"Supabase not configured — alert logged locally only")


def save_attack_to_supabase(record: Dict):
    """Save attack log to Supabase."""
    client = get_supabase_client()
    if client:
        try:
            clean_record = {
                "packet_id": record.get("packet_id"),
                "source_ip": record.get("source_ip"),
                "dest_ip": record.get("dest_ip"),
                "protocol_type": record.get("protocol_type"),
                "service": record.get("service"),
                "flag": record.get("flag"),
                "attack_type": record.get("prediction", record.get("attack_category")),
                "prediction": record.get("prediction"),
                "severity": SEVERITY_MAP.get(record.get("prediction", ""), "MEDIUM"),
                "duration": record.get("duration", 0),
                "src_bytes": record.get("src_bytes", 0),
                "dst_bytes": record.get("dst_bytes", 0),
                "timestamp": record.get("timestamp"),
            }
            client.table("attack_logs").insert(clean_record).execute()
        except Exception as e:
            logger.error(f"Supabase attack_logs save failed: {e}")


def save_traffic_to_supabase(records: List[Dict]):
    """Save traffic logs to Supabase."""
    client = get_supabase_client()
    if client:
        try:
            clean_records = []
            for r in records:
                clean_records.append({
                    "packet_id": r.get("packet_id"),
                    "source_ip": r.get("source_ip"),
                    "dest_ip": r.get("dest_ip"),
                    "protocol_type": r.get("protocol_type"),
                    "service": r.get("service"),
                    "flag": r.get("flag"),
                    "prediction": r.get("prediction", "normal"),
                    "attack_category": r.get("attack_category"),
                    "label": r.get("label"),
                    "duration": r.get("duration", 0),
                    "src_bytes": r.get("src_bytes", 0),
                    "dst_bytes": r.get("dst_bytes", 0),
                    "timestamp": r.get("timestamp"),
                })
            # Batch insert (Supabase supports batch)
            if clean_records:
                client.table("traffic_logs").insert(clean_records).execute()
        except Exception as e:
            logger.error(f"Supabase traffic_logs save failed: {e}")


def notify_backend(alert: Dict):
    """Send alert to the backend API via HTTP POST for WebSocket broadcast."""
    try:
        response = http_requests.post(
            f"{BACKEND_URL}/api/alerts/new",
            json=alert,
            timeout=2,
        )
        if response.status_code == 200:
            logger.info(f"Backend notified: {alert.get('packet_id', 'unknown')}")
    except Exception:
        # Backend might not be running; that's OK
        pass


def simulate_firewall_action(action: str, source_ip: str, attack_type: str):
    """Simulate firewall prevention actions."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if action == "BLOCK_IP":
        msg = (
            f"FIREWALL ACTION: {action} | "
            f"Blocking IP {source_ip} | "
            f"Reason: {attack_type} attack detected | "
            f"Time: {timestamp} | "
            f"Rule: netsh advfirewall firewall add rule name=\"Block {source_ip}\" dir=in action=block remoteip={source_ip}"
        )
    elif action == "THROTTLE_CONNECTION":
        msg = (
            f"FIREWALL ACTION: {action} | "
            f"Throttling connections from {source_ip} | "
            f"Reason: {attack_type} activity detected | "
            f"Time: {timestamp} | "
            f"Rule: New-NetQosPolicy -Name \"Throttle {source_ip}\" -IPDstPrefixMatchCondition {source_ip} -ThrottleRateActionBitsPerSecond 100000"
        )
    else:
        msg = f"FIREWALL ACTION: MONITOR | Monitoring {source_ip} for {attack_type}"

    logger.warning(msg)
    return msg


def create_alert(record: Dict) -> Dict:
    """Create a structured alert from an attack record."""
    attack_type = record.get("prediction", record.get("attack_category", "unknown"))
    source_ip = record.get("source_ip", "unknown")
    dest_ip = record.get("dest_ip", "unknown")
    packet_id = record.get("packet_id", "unknown")
    timestamp = record.get("timestamp", datetime.now().isoformat())

    severity = SEVERITY_MAP.get(attack_type, "MEDIUM")
    action = ACTION_MAP.get(attack_type, "MONITOR")

    alert = {
        "alert_id": f"ALT-{int(time.time()*1000)}",
        "attack_type": attack_type,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "packet_id": packet_id,
        "timestamp": timestamp,
        "detected_at": datetime.now().isoformat(),
        "severity": severity,
        "action": action,
        "status": "ACTIVE",
        "protocol": record.get("protocol_type", "unknown"),
        "service": record.get("service", "unknown"),
        "src_bytes": record.get("src_bytes", 0),
        "dst_bytes": record.get("dst_bytes", 0),
        "description": f"{severity} severity {attack_type} attack detected from {source_ip} to {dest_ip}",
    }

    return alert


def process_single_alert(record: Dict) -> Dict:
    """Process a single attack detection."""
    alert = create_alert(record)

    # 1. Log the alert
    log_msg = (
        f"{alert['severity']:>8} | "
        f"{alert['attack_type']:>6} | "
        f"Src: {alert['source_ip']:>15} | "
        f"Dst: {alert['dest_ip']:>15} | "
        f"Action: {alert['action']}"
    )
    logger.warning(log_msg)

    # 2. Save to Supabase
    save_alert_to_supabase(alert)
    save_attack_to_supabase(record)

    # 3. Simulate firewall action
    simulate_firewall_action(alert["action"], alert["source_ip"], alert["attack_type"])

    # 4. Notify backend for WebSocket broadcast
    notify_backend(alert)

    return alert


def process_alerts(records: List[Dict]) -> List[Dict]:
    """Process a batch of attack records and generate alerts."""
    alerts = []
    for record in records:
        alert = process_single_alert(record)
        alerts.append(alert)

    # Summary
    if alerts:
        attack_counts = {}
        for a in alerts:
            t = a["attack_type"]
            attack_counts[t] = attack_counts.get(t, 0) + 1

        summary = " | ".join(f"{k}: {v}" for k, v in attack_counts.items())
        logger.warning(f"BATCH SUMMARY | {len(alerts)} alerts | {summary}")

    return alerts


def print_alert_banner():
    """Print formatted alert banner for console."""
    print(f"""
╔══════════════════════════════════════════════════════════╗
║         🛡️  IDS ALERT & PREVENTION SYSTEM  🛡️           ║
╠══════════════════════════════════════════════════════════╣
║  Status    : ACTIVE                                      ║
║  Log File  : {ALERTS_LOG_FILE:<42} ║
║  Supabase  : {'Configured' if SUPABASE_URL else 'Not configured':<42} ║
║  Backend   : {BACKEND_URL:<42} ║
╚══════════════════════════════════════════════════════════╝
    """)


# ──────────────────────────────────────────────
#  Standalone mode: Demo alerts
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print_alert_banner()

    sample_attacks = [
        {
            "prediction": "dos",
            "source_ip": "192.168.1.15",
            "dest_ip": "10.0.0.1",
            "packet_id": "PKT-00000001",
            "timestamp": datetime.now().isoformat(),
            "protocol_type": "tcp",
            "service": "http",
            "src_bytes": 1032,
            "dst_bytes": 0,
        },
        {
            "prediction": "u2r",
            "source_ip": "172.16.0.5",
            "dest_ip": "10.0.0.2",
            "packet_id": "PKT-00000002",
            "timestamp": datetime.now().isoformat(),
            "protocol_type": "tcp",
            "service": "telnet",
            "src_bytes": 2048,
            "dst_bytes": 512,
        },
        {
            "prediction": "probe",
            "source_ip": "192.168.1.30",
            "dest_ip": "10.0.0.3",
            "packet_id": "PKT-00000003",
            "timestamp": datetime.now().isoformat(),
            "protocol_type": "icmp",
            "service": "eco_i",
            "src_bytes": 18,
            "dst_bytes": 0,
        },
    ]

    print("  Processing sample alerts...\n")
    alerts = process_alerts(sample_attacks)
    print(f"\n  ✅ Processed {len(alerts)} alerts")
    print(f"  📄 Check log: {ALERTS_LOG_FILE}")
