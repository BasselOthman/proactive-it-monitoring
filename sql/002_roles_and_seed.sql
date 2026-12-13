-- Run as a PostgreSQL superuser (e.g., postgres) on MON-SERVER (10.0.0.10)
-- Creates an isolated role that ONLY has access to proactive_monitor.
-- Replace 'CHANGE_ME_STRONG_PASSWORD' before running.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'itmonitor_app') THEN
        CREATE ROLE itmonitor_app LOGIN PASSWORD 'CHANGE_ME_STRONG_PASSWORD';
    END IF;
END
$$;

-- Revoke default public connect if needed, and grant access strictly to proactive_monitor
GRANT CONNECT ON DATABASE proactive_monitor TO itmonitor_app;

\c proactive_monitor

GRANT USAGE ON SCHEMA public TO itmonitor_app;
GRANT SELECT, INSERT, UPDATE ON TABLE
    monitored_devices,
    device_metrics,
    monitoring_incidents,
    remediation_logs,
    monitoring_settings
TO itmonitor_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO itmonitor_app;

-- Seed core servers + pilot workstation (expand as you roll out GPO)
INSERT INTO monitored_devices (computer_name, fqdn, department, device_type, os_name, is_enabled, shift_aware, notes)
VALUES
    ('MON-SERVER', 'MON-SERVER.corp.example.com', 'IT', 'server', 'Windows Server 2019 Datacenter Evaluation', TRUE, FALSE, 'Monitoring & Ticketing DB server (10.0.0.10)'),
    ('DC',           'DC-01.corp.example.com',           'IT', 'dc',     'Windows Server 2019 Standard',              TRUE, FALSE, 'Primary Domain Controller'),
    ('WORKSTATION-01',      'WORKSTATION-01.corp.example.com',      'IT', 'workstation', 'Windows 11 Pro',                       TRUE, TRUE,  'Phase 1 pilot workstation')
ON CONFLICT (computer_name) DO NOTHING;
