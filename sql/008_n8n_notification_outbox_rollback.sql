-- Proactive IT Monitoring System - Rollback for Migration 008 (Phase 12)
-- Safely removes only the Phase 12 notification tables and settings keys.
-- Preserves all Phase 1-11 monitoring tables, incidents, metrics, and remediation records.

DROP TABLE IF EXISTS notification_health_events;
DROP TABLE IF EXISTS notification_outbox;
DROP TABLE IF EXISTS notification_states;
DROP TABLE IF EXISTS sustained_metric_windows;

DELETE FROM monitoring_settings
WHERE setting_key IN (
    'n8n_notifications_enabled',
    'notification_mode',
    'server_cpu_crit_pct',
    'server_ram_crit_pct',
    'server_perf_sustained_minutes',
    'server_perf_recovery_pct',
    'server_perf_recovery_minutes',
    'server_disk_crit_pct',
    'notification_dedup_enabled',
    'notification_max_retries'
);
