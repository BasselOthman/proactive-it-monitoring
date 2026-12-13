-- Proactive IT Monitoring System - Additive Migration 004
-- Creates least-privilege portal role (itmonitor_portal) and adds incident audit columns.
-- Non-destructive: preserves all existing tables, rows, and indexes.
-- After running as postgres, set the role password interactively in psql via: \password itmonitor_portal

ALTER TABLE monitoring_incidents
    ADD COLUMN IF NOT EXISTS acknowledged_at   TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS acknowledged_by   VARCHAR(120),
    ADD COLUMN IF NOT EXISTS resolved_by       VARCHAR(120),
    ADD COLUMN IF NOT EXISTS resolution_notes  TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'itmonitor_portal') THEN
        CREATE ROLE itmonitor_portal LOGIN;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE proactive_monitor TO itmonitor_portal;
GRANT USAGE ON SCHEMA public TO itmonitor_portal;

GRANT SELECT ON TABLE
    monitored_devices,
    device_metrics,
    monitoring_incidents,
    remediation_logs,
    monitoring_settings,
    monitor_runs
TO itmonitor_portal;

GRANT UPDATE (
    status,
    resolved_at,
    acknowledged_at,
    acknowledged_by,
    resolved_by,
    resolution_notes
) ON TABLE monitoring_incidents TO itmonitor_portal;
