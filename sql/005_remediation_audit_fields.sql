-- Proactive IT Monitoring System - Additive Migration 005 (Proposed for Phase 7)
-- Adds structured auto-fix audit columns to remediation_logs without altering existing rows.
-- DO NOT EXECUTE against production until Phase 7 deployment is explicitly approved.

ALTER TABLE remediation_logs
    ADD COLUMN IF NOT EXISTS remediation_id      VARCHAR(60),
    ADD COLUMN IF NOT EXISTS status              VARCHAR(30) NOT NULL DEFAULT 'succeeded',
    ADD COLUMN IF NOT EXISTS description         TEXT,
    ADD COLUMN IF NOT EXISTS execution_result    TEXT,
    ADD COLUMN IF NOT EXISTS verification_result TEXT,
    ADD COLUMN IF NOT EXISTS failure_reason      TEXT,
    ADD COLUMN IF NOT EXISTS is_dry_run          BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW();

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_remediation_logs_status'
          AND conrelid = 'remediation_logs'::regclass
    ) THEN
        ALTER TABLE remediation_logs
            ADD CONSTRAINT chk_remediation_logs_status
            CHECK (status IN (
                'skipped',
                'blocked',
                'dry_run',
                'running',
                'succeeded',
                'failed',
                'verification_failed'
            ));
    END IF;
END
$$;

-- Backfill any pre-005 failed rows that received the column default on migration
UPDATE remediation_logs
SET status = 'failed'
WHERE remediation_id IS NULL
  AND status = 'succeeded'
  AND success = FALSE;

CREATE INDEX IF NOT EXISTS idx_remediation_logs_status_time
    ON remediation_logs (status, executed_at DESC);

CREATE INDEX IF NOT EXISTS idx_remediation_logs_incident_time
    ON remediation_logs (incident_id, executed_at DESC);

-- Prevent concurrent 'running' remediation locks for the same (device_id, target_name)
CREATE UNIQUE INDEX IF NOT EXISTS uq_remediation_running_device_target
    ON remediation_logs (device_id, COALESCE(target_name, ''))
    WHERE status = 'running';

GRANT SELECT, INSERT, UPDATE ON TABLE remediation_logs TO itmonitor_app;
GRANT SELECT ON TABLE remediation_logs TO itmonitor_portal;
