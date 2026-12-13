-- Proactive IT Monitoring System - Additive Migration 008 (Phase 12)
-- Adds durable n8n critical email notification state, outbox, health events, and sustained server metric windows.
-- Strictly targets proactive_monitor only; never touches companion_app_db.
-- Safe and additive: preserves all existing tables, rows, constraints, and indexes.

CREATE TABLE IF NOT EXISTS sustained_metric_windows (
    id                      BIGSERIAL PRIMARY KEY,
    device_id               BIGINT NOT NULL REFERENCES monitored_devices(id) ON DELETE CASCADE,
    metric_name             VARCHAR(30) NOT NULL
                            CHECK (metric_name IN ('cpu_pct', 'ram_used_pct', 'c_disk_used_pct')),
    state                   VARCHAR(20) NOT NULL DEFAULT 'normal'
                            CHECK (state IN ('normal', 'breaching', 'active', 'recovering')),
    breach_started_at       TIMESTAMPTZ,
    last_breach_sample_at   TIMESTAMPTZ,
    breach_sample_count     INTEGER NOT NULL DEFAULT 0,
    recovery_started_at     TIMESTAMPTZ,
    last_recovery_sample_at TIMESTAMPTZ,
    recovery_sample_count   INTEGER NOT NULL DEFAULT 0,
    last_observed_at        TIMESTAMPTZ,
    last_value              NUMERIC(6,2),
    peak_value              NUMERIC(6,2),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_sustained_metric_device UNIQUE (device_id, metric_name)
);

CREATE TABLE IF NOT EXISTS notification_states (
    id                      BIGSERIAL PRIMARY KEY,
    incident_fingerprint    VARCHAR(160) NOT NULL UNIQUE,
    device_id               BIGINT REFERENCES monitored_devices(id) ON DELETE CASCADE,
    incident_id             BIGINT REFERENCES monitoring_incidents(id) ON DELETE SET NULL,
    computer_name           VARCHAR(100) NOT NULL,
    device_type             VARCHAR(30) NOT NULL,
    incident_type           VARCHAR(80) NOT NULL,
    category                VARCHAR(60) NOT NULL,
    severity                VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'info')),
    lifecycle_state         VARCHAR(30) NOT NULL DEFAULT 'pending_alert'
                            CHECK (lifecycle_state IN (
                                'pending_alert',
                                'alert_sent',
                                'alert_failed',
                                'pending_recovery',
                                'recovered',
                                'suppressed'
                            )),
    is_alert_delivered      BOOLEAN NOT NULL DEFAULT FALSE,
    active_cycle_token      VARCHAR(80) NOT NULL,
    first_detected_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_detected_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    alert_sent_at           TIMESTAMPTZ,
    recovered_at            TIMESTAMPTZ,
    recovery_sent_at        TIMESTAMPTZ,
    original_metric_value   NUMERIC(10,2),
    recovered_metric_value  NUMERIC(10,2),
    threshold_value         NUMERIC(10,2),
    sustained_minutes       INTEGER,
    last_error              TEXT,
    retry_count             INTEGER NOT NULL DEFAULT 0,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notification_states_lifecycle
    ON notification_states (lifecycle_state, updated_at DESC);

CREATE TABLE IF NOT EXISTS notification_outbox (
    id                      BIGSERIAL PRIMARY KEY,
    notification_state_id   BIGINT REFERENCES notification_states(id) ON DELETE CASCADE,
    event_kind              VARCHAR(20) NOT NULL CHECK (event_kind IN ('critical_alert', 'recovery_alert')),
    incident_fingerprint    VARCHAR(160) NOT NULL,
    dedup_key               VARCHAR(200) NOT NULL UNIQUE,
    device_id               BIGINT REFERENCES monitored_devices(id) ON DELETE CASCADE,
    incident_id             BIGINT REFERENCES monitoring_incidents(id) ON DELETE SET NULL,
    computer_name           VARCHAR(100) NOT NULL,
    ip_address              VARCHAR(64),
    device_type             VARCHAR(30) NOT NULL,
    incident_type           VARCHAR(80) NOT NULL,
    category                VARCHAR(60) NOT NULL,
    severity                VARCHAR(20) NOT NULL,
    subject                 VARCHAR(255) NOT NULL,
    payload                 JSONB NOT NULL,
    delivery_status         VARCHAR(20) NOT NULL DEFAULT 'pending'
                            CHECK (delivery_status IN (
                                'pending',
                                'processing',
                                'sent',
                                'failed',
                                'dead_letter',
                                'suppressed'
                            )),
    attempt_count           INTEGER NOT NULL DEFAULT 0,
    max_attempts            INTEGER NOT NULL DEFAULT 5,
    next_attempt_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claimed_at              TIMESTAMPTZ,
    claimed_by              VARCHAR(120),
    sent_at                 TIMESTAMPTZ,
    last_error              TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notification_outbox_due
    ON notification_outbox (delivery_status, next_attempt_at ASC)
    WHERE delivery_status IN ('pending', 'failed');

CREATE INDEX IF NOT EXISTS idx_notification_outbox_created
    ON notification_outbox (created_at DESC);

CREATE TABLE IF NOT EXISTS notification_health_events (
    id              BIGSERIAL PRIMARY KEY,
    source          VARCHAR(60) NOT NULL,
    status          VARCHAR(20) NOT NULL CHECK (status IN ('healthy', 'degraded', 'failed')),
    outbox_id       BIGINT REFERENCES notification_outbox(id) ON DELETE SET NULL,
    error_message   TEXT,
    details         JSONB,
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notification_health_recorded
    ON notification_health_events (recorded_at DESC);

INSERT INTO monitoring_settings (setting_key, setting_value, description)
VALUES
    ('n8n_notifications_enabled', 'false', 'Master database flag for Phase 12 n8n critical email notifications'),
    ('notification_mode', 'test', 'Notification delivery mode: test or production'),
    ('server_cpu_crit_pct', '90', 'Server sustained CPU critical threshold percentage'),
    ('server_ram_crit_pct', '90', 'Server sustained RAM critical threshold percentage'),
    ('server_perf_sustained_minutes', '30', 'Consecutive minutes server CPU/RAM must exceed threshold before alerting'),
    ('server_perf_recovery_pct', '85', 'Server CPU/RAM hysteresis recovery threshold percentage'),
    ('server_perf_recovery_minutes', '10', 'Consecutive minutes server CPU/RAM must stay below recovery threshold'),
    ('server_disk_crit_pct', '95', 'Server sustained disk critical candidate threshold percentage'),
    ('notification_dedup_enabled', 'true', 'Enforce durable deduplication for critical email alerts'),
    ('notification_max_retries', '5', 'Maximum bounded SMTP/outbox retry attempts')
ON CONFLICT (setting_key) DO NOTHING;

-- Least-privilege grants for collector/watchdog role (itmonitor_app)
GRANT SELECT, INSERT, UPDATE ON TABLE
    sustained_metric_windows,
    notification_states,
    notification_outbox,
    notification_health_events
TO itmonitor_app;

GRANT USAGE, SELECT ON SEQUENCE
    sustained_metric_windows_id_seq,
    notification_states_id_seq,
    notification_outbox_id_seq,
    notification_health_events_id_seq
TO itmonitor_app;

-- Least-privilege grants for portal/n8n notification API role (itmonitor_portal)
GRANT SELECT ON TABLE
    sustained_metric_windows,
    notification_states,
    notification_outbox,
    notification_health_events
TO itmonitor_portal;

GRANT UPDATE (
    delivery_status,
    attempt_count,
    next_attempt_at,
    claimed_at,
    claimed_by,
    sent_at,
    last_error,
    updated_at
) ON TABLE notification_outbox TO itmonitor_portal;

GRANT UPDATE (
    lifecycle_state,
    is_alert_delivered,
    alert_sent_at,
    recovery_sent_at,
    last_error,
    retry_count,
    updated_at
) ON TABLE notification_states TO itmonitor_portal;

GRANT UPDATE (last_notified_at) ON TABLE monitoring_incidents TO itmonitor_portal;

GRANT INSERT ON TABLE notification_health_events TO itmonitor_portal;
GRANT USAGE, SELECT ON SEQUENCE notification_health_events_id_seq TO itmonitor_portal;
