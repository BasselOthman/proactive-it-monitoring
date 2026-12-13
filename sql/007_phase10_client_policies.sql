-- Proactive IT Monitoring System - Additive Migration 007 (Phase 10)
-- Seeds additional Phase 10 client autonomous, diagnostic-only, pending-review, and prohibited policies.
-- Requires PostgreSQL superuser / table owner (postgres) after migrations 005 & 006.
-- DO NOT EXECUTE without explicit administrator authorization.
-- Idempotent and safe: ON CONFLICT (policy_id) DO NOTHING preserves existing administrator changes.

INSERT INTO remediation_policies (
    policy_id, name, description, safety_classification, is_enabled, can_authorize,
    target_scope, eligible_device_types, trigger_conditions, prerequisites,
    cooldown_minutes, max_attempts_per_incident, timeout_seconds, rollback_behavior,
    policy_version, approved_by, approved_at
) VALUES
    (
        'REM-MON-INCOMPLETE-CYCLE-RECOVERY',
        'Incomplete Monitoring Cycle Recovery',
        'Recover abandoned monitor_runs rows stuck in status=''running'' older than 10 minutes left by an interrupted collector process.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'monitoring_engine', ARRAY['monitoring_engine'],
        'monitor_runs rows in status=''running'' older than 10 minutes',
        'Global collector mutex held by active cycle and active PostgreSQL connection',
        10, 1, 15,
        'Marks orphaned run failed with finished_at=NOW(); preserves full run history.',
        '1.0', 'Phase 10 Architecture Review', NOW()
    ),
    (
        'REM-MON-STALE-DNS-RECONCILE',
        'Stale DNS & Verified IP Reconciliation',
        'Reconcile false winrm_blocked alerts caused by 30-min DHCP IP rotation via Reverse PTR and Kerberos-verified IP checks, refreshing monitored_devices.ip_address without editing AD/DNS.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'monitoring_engine', ARRAY['monitoring_engine'],
        'Resolved host IP PTR or Kerberos WinRM reply identifies a different hostname than queried',
        'DNS PTR mismatch or Kerberos-verified IP ownership in current collector cycle',
        30, 1, 15,
        'Zero changes to AD, DNS records, SPNs, or client NICs; alerts reopen automatically if genuine WinRM block later occurs.',
        '1.0', 'Phase 10 Architecture Review', NOW()
    ),
    (
        'REM-CLIENT-WER-TEMP-CLEANUP',
        'Client Orphaned WER Temp Cleanup',
        'Remove orphaned *.tmp staging files >=14 days old strictly inside C:\ProgramData\Microsoft\Windows\WER\Temp on verified Windows clients during disk_high when zero crash/BSOD incidents are open and WerSvc/Updates are idle.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'client_device', ARRAY['workstation', 'laptop'],
        'incident_type=''disk_high'' AND C:\ProgramData\Microsoft\Windows\WER\Temp has orphaned *.tmp >=14 days',
        'Verified WinNT/Client, zero open BSOD/power/disk_io incidents, WerSvc != Running, TrustedInstaller/Updates idle, non-reparse directory, non-locked files',
        60, 1, 20,
        'Preserves ReportArchive, ReportQueue, Minidump, and user files; logs exact removed filenames and bytes freed.',
        '1.0', 'Phase 10 Non-Disruption Review', NOW()
    ),
    (
        'REM-CLIENT-MON-ARTIFACT-CLEANUP',
        'Client Monitoring Staging Artifact Cleanup',
        'Remove orphaned proactive_*.tmp staging files >=1 day old strictly inside C:\ProgramData\ProactiveMonitor\Temp on verified Windows clients.',
        'APPROVED_AUTONOMOUS', TRUE, TRUE, 'client_device', ARRAY['workstation', 'laptop'],
        'Orphaned proactive_*.tmp staging artifacts >=1 day old inside C:\ProgramData\ProactiveMonitor\Temp',
        'Verified WinNT/Client, exact C:\ProgramData\ProactiveMonitor\Temp path, non-reparse directory, unlocked files',
        60, 1, 15,
        'Strictly scoped to monitoring-created *.tmp artifacts; zero OS or user impact.',
        '1.0', 'Phase 10 Non-Disruption Review', NOW()
    ),
    (
        'REM-CLIENT-DNS-FLUSH-PENDING',
        'Client DNS Resolver Cache Flush (Pending Review)',
        'Flush client negative DNS cache via Clear-DnsClientCache; kept disabled pending review because flushing cache does not repair AD DNS A records and may affect active name lookups.',
        'DISABLED_PENDING_REVIEW', FALSE, TRUE, 'client_device', ARRAY['workstation', 'laptop'],
        'Explicitly authorized DNS resolver reset only',
        'Verified WinNT/Client; does not modify DNS servers, NICs, adapters, AD, or SPNs',
        60, 1, 10,
        'Client re-populates DNS cache naturally on demand.',
        '1.0', NULL, NULL
    ),
    (
        'DIAG-WU-CACHE-HEALTH',
        'Windows Update Cache & Active Install Diagnostics',
        'Inspect Windows Update pending reboot and active installer/TrustedInstaller state read-only without clearing SoftwareDistribution/Catroot2 or stopping wuauserv/BITS.',
        'DIAGNOSTIC_ONLY', TRUE, FALSE, 'client_device', ARRAY['workstation', 'laptop'],
        'Diagnostic inspection during disk_high or remediation pre-check',
        'WinRM Session 0 read-only service/process/registry check',
        15, 1, 10,
        'Read-only diagnostic; zero Windows Update files or services modified.',
        '1.0', 'Phase 10 Architecture Review', NOW()
    ),
    (
        'DIAG-TIME-SYNC-SKEW',
        'Windows Time Skew Diagnostics',
        'Passively compare client system clock against collector UTC (>120s threshold) without altering system time, time sources, or W32Time service.',
        'DIAGNOSTIC_ONLY', TRUE, FALSE, 'client_device', ARRAY['workstation', 'laptop'],
        'Clock skew >120 seconds between collector and WinRM client',
        'Read-only DateTime comparison over WinRM',
        15, 1, 10,
        'Read-only diagnostic; zero clock or Kerberos disruption.',
        '1.0', 'Phase 10 Architecture Review', NOW()
    ),
    (
        'PROHIB-WU-CACHE-RESET',
        'Clear Windows Update Cache or Stop wuauserv',
        'Permanently prohibited: clearing SoftwareDistribution/Catroot2 or stopping/restarting wuauserv/BITS risks interrupting active Windows Updates.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    ),
    (
        'PROHIB-TIME-SERVICE-MUTATION',
        'Mutate System Clock or Windows Time Service',
        'Permanently prohibited: changing system clock, time sources, or restarting W32Time can disrupt Kerberos tickets and active user sessions.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    ),
    (
        'PROHIB-GPO-REMOTE-REFRESH',
        'Autonomous Remote GPO Push or AD Modification',
        'Permanently prohibited: autonomous Invoke-GPUpdate or Group Policy/AD/DNS/ACL modifications are blocked without separate manual authorization.',
        'PROHIBITED', FALSE, FALSE, 'prohibited', ARRAY[]::TEXT[],
        'Never eligible',
        'Permanently blocked in code',
        0, 0, 0,
        'Cannot execute under any configuration.',
        '1.0', NULL, NULL
    )
ON CONFLICT (policy_id) DO NOTHING;
