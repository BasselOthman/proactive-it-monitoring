-- Proactive IT Monitoring System - Additive Migration 009
-- Grants DELETE privilege on monitoring_incidents to itmonitor_portal for bulk incident deletion.
-- Linked audit/outbox tables (remediation_logs, notification_outbox, notification_states)
-- already define ON DELETE SET NULL on incident_id, preserving historical records.

GRANT DELETE ON TABLE monitoring_incidents TO itmonitor_portal;
