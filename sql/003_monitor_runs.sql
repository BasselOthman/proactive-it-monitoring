-- Proactive IT Monitoring System - Additive Migration 003
-- Adds monitor_runs table to track every scheduled/manual monitoring cycle.
-- Non-destructive: does not alter or drop existing tables.

CREATE TABLE IF NOT EXISTS monitor_runs (
    id               BIGSERIAL PRIMARY KEY,
    started_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at      TIMESTAMPTZ,
    status           VARCHAR(30) NOT NULL DEFAULT 'running'
                     CHECK (status IN ('running', 'success', 'partial', 'failed', 'skipped_overlap')),
    devices_checked  INTEGER NOT NULL DEFAULT 0,
    incidents_opened INTEGER NOT NULL DEFAULT 0,
    duration_ms      INTEGER,
    host_name        VARCHAR(100),
    error_message    TEXT
);

CREATE INDEX IF NOT EXISTS idx_monitor_runs_started_at
    ON monitor_runs (started_at DESC);

CREATE INDEX IF NOT EXISTS idx_monitor_runs_status_finished
    ON monitor_runs (status, finished_at DESC);

GRANT SELECT, INSERT, UPDATE ON TABLE monitor_runs TO itmonitor_app;
GRANT USAGE, SELECT ON SEQUENCE monitor_runs_id_seq TO itmonitor_app;
