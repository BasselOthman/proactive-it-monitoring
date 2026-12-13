-- Proactive IT Monitoring System - Additive Migration 006 (Phase 9)
-- Adds centralized remediation policy registry, policy change audit log, and nullable device_id for monitoring-engine self-heal logs.
-- Requires PostgreSQL superuser / table owner (postgres). DO NOT EXECUTE without explicit admin authorization.
-- Safe and additive: preserves all existing rows, tables, constraints, and indexes.

ALTER TABLE remediation_logs
    ALTER COLUMN device_id DROP NOT NULL;

ALTER TABLE remediation_logs
    ADD COLUMN IF NOT EXISTS policy_version        VARCHAR(20),
    ADD COLUMN IF NOT EXISTS safety_classification VARCHAR(40),
    ADD COLUMN IF NOT EXISTS target_scope          VARCHAR(30) NOT NULL DEFAULT 'client_device';

CREATE TABLE IF NOT EXISTS remediation_policies (
    policy_id                  VARCHAR(60) PRIMARY KEY,
    name                       VARCHAR(120) NOT NULL,
    description                TEXT NOT NULL,
    safety_classification      VARCHAR(40) NOT NULL
                               CHECK (safety_classification IN (
                                   'APPROVED_AUTONOMOUS',
                                   'DISABLED_PENDING_REVIEW',
                                   'DIAGNOSTIC_ONLY',
                                   'PROHIBITED'
                               )),
    is_enabled                 BOOLEAN NOT NULL DEFAULT FALSE,
    can_authorize              BOOLEAN NOT NULL DEFAULT FALSE,
    target_scope               VARCHAR(30) NOT NULL DEFAULT 'client_device',
    eligible_device_types      TEXT[] NOT NULL DEFAULT '{}',
    trigger_conditions         TEXT NOT NULL,
    prerequisites              TEXT NOT NULL,
    cooldown_minutes           INTEGER NOT NULL DEFAULT 30,
    max_attempts_per_incident  INTEGER NOT NULL DEFAULT 1,
    timeout_seconds            INTEGER NOT NULL DEFAULT 15,
    rollback_behavior          TEXT,
    policy_version             VARCHAR(20) NOT NULL DEFAULT '1.0',
    approved_by                VARCHAR(120),
    approved_at                TIMESTAMPTZ,
    updated_by                 VARCHAR(120),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS remediation_policy_audit (
    id                      BIGSERIAL PRIMARY KEY,
    policy_id               VARCHAR(60) NOT NULL REFERENCES remediation_policies(policy_id) ON DELETE CASCADE,
    action                  VARCHAR(30) NOT NULL
                            CHECK (action IN ('authorized', 'enabled', 'disabled', 'blocked_tamper', 'blocked_unauthorized')),
    previous_classification VARCHAR(40),
    new_classification      VARCHAR(40),
    previous_enabled        BOOLEAN,
    new_enabled             BOOLEAN,
    changed_by              VARCHAR(120) NOT NULL,
    notes                   TEXT,
    changed_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_remediation_policy_audit_time
    ON remediation_policy_audit (changed_at DESC);

INSERT INTO remediation_policies (
    policy_id, name, description, safety_classification, is_enabled, can_authorize,
    target_scope, eligible_device_types, trigger_conditions, prerequisites,
    cooldown_minutes, max_attempts_per_incident, timeout_seconds, rollback_behavior,
    policy_version, approved_by, approved_at
) VALUES
    (
        'REM-MON-STALE-LOCK-RECOVERY',
        'Stale Remediation Lock Recovery',
        'Recover orphaned running remediation audit locks older than 5 minutes left by an interrupted collector run.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'monitoring_engine', ARRAY['monitoring_engine'],
        'remediation_logs rows in status=''running'' older than 5 minutes',
        'Active PostgreSQL connection and migration 005/006 audit columns',
        5, 1, 15,
        'Marks orphaned lock failed (interrupted), preserving cooldown and max-attempt guards.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'REM-MON-CACHE-SELFHEAL',
        'Predictive Event Cache Self-Heal',
        'Recover corrupted, empty, or truncated predictive_seen_events.json cache and remove orphaned .tmp files inside collector LogDirectory.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'monitoring_engine', ARRAY['monitoring_engine'],
        'predictive_seen_events.json corrupted/empty or stale .tmp artifact present',
        'Writable collector LogDirectory; DB baseline or forward-only UTC cutoff',
        5, 1, 15,
        'Atomic .tmp -> Move-Item replacement; falls back to forward-only cutoff without modifying endpoints.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'REM-MON-LOG-RETENTION-CLEANUP',
        'Collector Log Retention Cleanup',
        'Prune expired monitor_*.log files strictly inside collector LogDirectory beyond Execution.LogRetentionDays.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'monitoring_engine', ARRAY['monitoring_engine'],
        'monitor_*.log files in Execution.LogDirectory older than LogRetentionDays',
        'Configured LogDirectory and LogRetentionDays > 0',
        60, 1, 15,
        'Strictly scoped to monitor_*.log inside Execution.LogDirectory; zero user or OS files touched.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'REM-SVC-START-SPOOLER',
        'Start Stopped Print Spooler Service',
        'Start the Print Spooler service on verified Windows client workstations/laptops when SpoolerStatus=''Stopped'' and StartType != ''Disabled''.',
        'DISABLED_PENDING_REVIEW', FALSE, TRUE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type=''spooler_issue'' AND SpoolerStatus=''Stopped''',
        'Verified Windows client (WinNT/Client), StartType != ''Disabled'', service-start ACL for svc_itmonitor, global remediation enabled',
        30, 1, 15,
        'Service can be stopped manually; starting Spooler may resume queued print jobs and remains disabled pending operational review.',
        '1.0', NULL, NULL
    ),
    (
        'REM-SVC-START-ALLOWLIST',
        'Start Allowlisted Workstation Service',
        'Start an explicitly allowlisted non-critical service on verified Windows client workstations/laptops when stopped and not Disabled.',
        'DISABLED_PENDING_REVIEW', FALSE, TRUE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type=''service_stopped:<svc>'' in AllowedWorkstationServices',
        'Verified Windows client (WinNT/Client), service in AllowedWorkstationServices, not in NeverTouchServices, StartType != ''Disabled''',
        30, 1, 15,
        'Remove service from AllowedWorkstationServices or disable policy.',
        '1.0', NULL, NULL
    ),
    (
        'DIAG-STUCK-PRINT-QUEUE',
        'Stuck Print Queue Diagnostics',
        'Detect and report queued/stuck print jobs while Spooler is Running without restarting Spooler or deleting spool files.',
        'DIAGNOSTIC_ONLY', TRUE, FALSE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type=''spooler_issue'' AND SpoolerStatus=''Running'' AND StuckPrintJobs > 0',
        'WinRM Session 0 read-only LocalPrintServer check',
        15, 1, 10,
        'Read-only diagnostic; no target changes performed.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'DIAG-DISK-PRESSURE',
        'Disk Capacity Diagnostics',
        'Report C: drive high utilization incidents (>=85% warning, >=92% critical) without deleting any files.',
        'DIAGNOSTIC_ONLY', TRUE, FALSE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type=''disk_high''',
        'Read-only DriveInfo check',
        15, 1, 10,
        'Read-only diagnostic; no files modified or deleted.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'DIAG-HIGH-RESOURCE',
        'High CPU / RAM Diagnostics',
        'Report high CPU or RAM usage incidents without terminating any employee applications or processes.',
        'DIAGNOSTIC_ONLY', TRUE, FALSE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type IN (''cpu_high'', ''ram_high'')',
        'Read-only ComputerInfo and Get-Counter check',
        15, 1, 10,
        'Read-only diagnostic; no processes killed.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'DIAG-WINRM-KERBEROS',
        'WinRM / Kerberos Reachability Diagnostics',
        'Report TCP 5985 / Kerberos SPN / WinRM reachability errors without modifying DNS, SPNs, AD, or GPOs.',
        'DIAGNOSTIC_ONLY', TRUE, FALSE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type IN (''winrm_blocked'', ''winrm_error'')',
        'TCP 5985 probe and WinRM Invoke-Command diagnostic',
        15, 1, 10,
        'Read-only diagnostic; zero AD/DNS/GPO modifications.',
        '1.0', 'Phase 9 Architecture Review', NOW()
    ),
    (
        'PROHIB-PROC-TERMINATE',
        'Terminate Employee Processes',
        'Permanently prohibited: terminating employee applications or processes risks silent data loss.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    ),
    (
        'PROHIB-DEVICE-REBOOT',
        'Reboot or Shut Down Devices',
        'Permanently prohibited: automated workstation or server reboots/shutdowns interrupt employee work.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    ),
    (
        'PROHIB-PRINT-QUEUE-CLEAR',
        'Clear Print Queue or Restart Active Spooler',
        'Permanently prohibited: deleting spool files or forcing Spooler restart destroys active employee print jobs.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    ),
    (
        'PROHIB-TEMP-USER-DELETE',
        'Delete Workstation Temp or User Files',
        'Permanently prohibited: arbitrary temp or user file deletion risks corrupting open installers or employee files.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    ),
    (
        'PROHIB-SERVER-REMEDIATION',
        'Server & Domain Controller Remediation',
        'Permanently prohibited: MON-SERVER, DC, all Windows Servers, and unverified devices can never receive automated remediation.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    )
ON CONFLICT (policy_id) DO NOTHING;

GRANT SELECT, INSERT, UPDATE ON TABLE remediation_logs TO itmonitor_app;
GRANT SELECT ON TABLE remediation_policies TO itmonitor_app;
GRANT SELECT, INSERT ON TABLE remediation_policy_audit TO itmonitor_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO itmonitor_app;

GRANT SELECT ON TABLE remediation_logs, remediation_policies, remediation_policy_audit TO itmonitor_portal;
GRANT UPDATE (
    safety_classification,
    is_enabled,
    approved_by,
    approved_at,
    updated_by,
    updated_at
) ON TABLE remediation_policies TO itmonitor_portal;
GRANT INSERT ON TABLE remediation_policy_audit TO itmonitor_portal;
GRANT USAGE, SELECT ON SEQUENCE remediation_policy_audit_id_seq TO itmonitor_portal;
