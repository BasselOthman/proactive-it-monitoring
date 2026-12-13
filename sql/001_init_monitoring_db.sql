-- Proactive IT Monitoring System - PostgreSQL 16 Schema
-- Run against a dedicated database (recommended: proactive_monitor) on MON-SERVER (10.0.0.10).
--
-- Example creation via psql:
--   CREATE DATABASE proactive_monitor;
--   \c proactive_monitor
--   \i 001_init_monitoring_db.sql

CREATE TABLE IF NOT EXISTS monitored_devices (
    id              BIGSERIAL PRIMARY KEY,
    computer_name   VARCHAR(100) NOT NULL UNIQUE,
    fqdn            VARCHAR(255),
    department      VARCHAR(100),
    ip_address      INET,
    device_type     VARCHAR(30) NOT NULL DEFAULT 'workstation'
                    CHECK (device_type IN ('workstation', 'server', 'dc', 'laptop')),
    os_name         VARCHAR(150),
    is_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    shift_aware     BOOLEAN NOT NULL DEFAULT TRUE,
    last_status     VARCHAR(30) NOT NULL DEFAULT 'unknown',
    last_seen_at    TIMESTAMPTZ,
    notes           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_metrics (
    id                  BIGSERIAL PRIMARY KEY,
    device_id           BIGINT NOT NULL REFERENCES monitored_devices(id) ON DELETE CASCADE,
    sampled_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ping_ok             BOOLEAN NOT NULL,
    winrm_ok            BOOLEAN NOT NULL,
    cpu_pct             NUMERIC(5,2),
    ram_used_pct        NUMERIC(5,2),
    c_disk_used_pct     NUMERIC(5,2),
    spooler_status      VARCHAR(30),
    spooler_job_count   INTEGER,
    service_issues      JSONB,
    raw_error           TEXT
);

CREATE INDEX IF NOT EXISTS idx_device_metrics_device_time
    ON device_metrics (device_id, sampled_at DESC);

CREATE TABLE IF NOT EXISTS monitoring_incidents (
    id                  BIGSERIAL PRIMARY KEY,
    device_id           BIGINT NOT NULL REFERENCES monitored_devices(id) ON DELETE CASCADE,
    incident_type       VARCHAR(60) NOT NULL,
    severity            VARCHAR(20) NOT NULL
                        CHECK (severity IN ('info', 'warning', 'critical')),
    status              VARCHAR(20) NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'acknowledged', 'resolved')),
    summary             TEXT NOT NULL,
    details             JSONB,
    first_detected_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_detected_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at         TIMESTAMPTZ,
    last_notified_at    TIMESTAMPTZ,
    occurrence_count    INTEGER NOT NULL DEFAULT 1
);

-- Enforce at most one open incident per (device, incident_type) for clean alert deduplication
CREATE UNIQUE INDEX IF NOT EXISTS uq_open_incident_per_device_type
    ON monitoring_incidents (device_id, incident_type)
    WHERE status = 'open';

CREATE INDEX IF NOT EXISTS idx_incidents_status_time
    ON monitoring_incidents (status, last_detected_at DESC);

CREATE TABLE IF NOT EXISTS remediation_logs (
    id              BIGSERIAL PRIMARY KEY,
    incident_id     BIGINT REFERENCES monitoring_incidents(id) ON DELETE SET NULL,
    device_id       BIGINT NOT NULL REFERENCES monitored_devices(id) ON DELETE CASCADE,
    action_name     VARCHAR(80) NOT NULL,
    target_name     VARCHAR(120),
    success         BOOLEAN NOT NULL,
    result_message  TEXT,
    duration_ms     INTEGER,
    executed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_remediation_logs_device_time
    ON remediation_logs (device_id, executed_at DESC);

CREATE TABLE IF NOT EXISTS monitoring_settings (
    setting_key     VARCHAR(80) PRIMARY KEY,
    setting_value   TEXT NOT NULL,
    description     TEXT,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO monitoring_settings (setting_key, setting_value, description)
VALUES
    ('remediation_enabled', 'false', 'Master kill-switch for automatic remediation (start in read-only mode)'),
    ('shift_start_local', '08:00', 'Local factory shift start time (HH:MM) for offline workstation alerts'),
    ('shift_end_local', '17:00', 'Local factory shift end time (HH:MM) for offline workstation alerts'),
    ('shift_days', 'Sun,Mon,Tue,Wed,Thu', 'Active shift days for offline workstation alerting'),
    ('disk_warn_pct', '85', 'Warn when C: drive used percentage reaches or exceeds this value'),
    ('disk_crit_pct', '92', 'Critical alert when C: drive used percentage reaches or exceeds this value'),
    ('cpu_warn_pct', '90', 'Warn when CPU utilization exceeds this percentage'),
    ('ram_warn_pct', '90', 'Warn when RAM utilization exceeds this percentage'),
    ('spooler_stuck_minutes', '3', 'Minutes a print job can remain queued before flagging/remediation'),
    ('alert_renotify_minutes', '60', 'Minutes before re-notifying on a still-open incident')
ON CONFLICT (setting_key) DO NOTHING;
