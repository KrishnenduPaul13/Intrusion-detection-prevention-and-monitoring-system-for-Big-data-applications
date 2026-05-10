-- =============================================================
--  Supabase SQL Schema — Real-Time IDS Database
-- =============================================================
--  Run this in the Supabase SQL Editor to create all tables.
-- =============================================================

-- 1. Traffic Logs — All processed network traffic
CREATE TABLE IF NOT EXISTS traffic_logs (
    id              BIGSERIAL PRIMARY KEY,
    packet_id       TEXT,
    source_ip       TEXT,
    dest_ip         TEXT,
    protocol_type   TEXT,
    service         TEXT,
    flag            TEXT,
    duration        REAL DEFAULT 0,
    src_bytes       REAL DEFAULT 0,
    dst_bytes       REAL DEFAULT 0,
    prediction      TEXT DEFAULT 'normal',
    attack_category TEXT,
    label           TEXT,
    timestamp       TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Attack Logs — Detected attacks only
CREATE TABLE IF NOT EXISTS attack_logs (
    id              BIGSERIAL PRIMARY KEY,
    packet_id       TEXT,
    source_ip       TEXT,
    dest_ip         TEXT,
    protocol_type   TEXT,
    service         TEXT,
    flag            TEXT,
    attack_type     TEXT,
    prediction      TEXT,
    severity        TEXT DEFAULT 'MEDIUM',
    duration        REAL DEFAULT 0,
    src_bytes       REAL DEFAULT 0,
    dst_bytes       REAL DEFAULT 0,
    timestamp       TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Alerts — Alert records with firewall actions
CREATE TABLE IF NOT EXISTS alerts (
    id              BIGSERIAL PRIMARY KEY,
    alert_id        TEXT UNIQUE,
    attack_type     TEXT,
    source_ip       TEXT,
    dest_ip         TEXT,
    packet_id       TEXT,
    severity        TEXT DEFAULT 'MEDIUM',
    action          TEXT,
    status          TEXT DEFAULT 'ACTIVE',
    protocol        TEXT,
    service         TEXT,
    src_bytes       REAL DEFAULT 0,
    dst_bytes       REAL DEFAULT 0,
    description     TEXT,
    timestamp       TEXT,
    detected_at     TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_traffic_created    ON traffic_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_prediction ON traffic_logs (prediction);
CREATE INDEX IF NOT EXISTS idx_attacks_created    ON attack_logs  (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_attacks_type       ON attack_logs  (attack_type);
CREATE INDEX IF NOT EXISTS idx_alerts_created     ON alerts       (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity    ON alerts       (severity);

-- Enable Row Level Security (optional — disable for development)
-- ALTER TABLE traffic_logs ENABLE ROW LEVEL SECURITY;
-- ALTER TABLE attack_logs  ENABLE ROW LEVEL SECURITY;
-- ALTER TABLE alerts       ENABLE ROW LEVEL SECURITY;
