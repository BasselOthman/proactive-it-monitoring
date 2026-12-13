# Proactive IT Monitoring & Autonomous Remediation Platform

An **agentless, fail-closed enterprise IT monitoring, predictive diagnostics, autonomous self-healing, and event-driven alerting system** built for Windows / Active Directory environments.

> **Template Notice:** All company names, domains, hostnames, IP addresses, user accounts, and emails in this repository use generic placeholders (`corp.example.com`, `MON-SERVER`, `10.0.0.10`). Replace them in your local `config\monitoring.config.json` and `portal\portal_config.json` (both gitignored) before deploying.

---

## Key Capabilities

- **Agentless WinRM Telemetry (`PowerShell 5.1`):** Asynchronous ICMP Ping + TCP `5985` probing (`Ping.SendPingAsync` / `TcpClient.BeginConnect`) and Kerberos-authenticated WinRM fan-out (`ThrottleLimit = 10`) running silently in Session 0 (`wsmprovhost.exe`) with zero endpoint agents or user disruption.
- **Predictive & Crash Diagnostics:** Bounded `System` Event Log queries (`Get-WinEvent -FilterHashtable`) detecting early hardware/OS warning signs (`precrash_disk_io`, `precrash_thermal_throttle`, `precrash_memory_low`, `precrash_gpu_hang`, `unexpected_bsod`, `unexpected_power_loss`) with clock-skew protection and a transactional post-DB-commit deduplication cache.
- **Fail-Closed Autonomous Remediation Policy Engine (`24` Policies):**
  - Classifies every action into `APPROVED_AUTONOMOUS`, `DISABLED_PENDING_REVIEW`, `DIAGNOSTIC_ONLY`, or `PROHIBITED`.
  - **Permanent Server/DC Exclusion:** `Test-RemediationDeviceSafety` unconditionally blocks monitoring servers, Domain Controllers, `LOCALHOST`, Windows Server OSes, and unverified devices before any allowlist or WinRM call.
  - **Immutable Safety Ceilings:** Both PowerShell and the FastAPI Portal clamp `PROHIB-*` and `DIAG-*` policies so they cannot be elevated even if config files or database rows are tampered with.
  - **Containment & Verification:** Atomic `'running'` DB execution locks, scoped cooldowns, TOCTOU/reparse/owner/file-lock/Windows-Update/crash-evidence checks, and independent post-execution verification.
- **FastAPI Web Portal & Zero-Dependency SPA (`Python 3.10+` / `Vanilla ES Modules`):**
  - Overview, Devices, Device Details (`1h`/`24h`/`7d`/`30d` custom SVG charts), Incidents (`acknowledge` / `resolve` / bulk delete), and Policy Registry & Audit views.
  - Native Windows Active Directory authentication (`advapi32.dll` `LogonUserW` + `TokenGroups`), HMAC-SHA256 `HttpOnly` signed sessions, CSRF protection, sliding-window login rate limiting, and fail-closed `Domain Admins` authorization for policy toggles.
- **Zero-Loss n8n Email Alerting Pipeline:**
  - PostgreSQL transactional outbox (`FOR UPDATE SKIP LOCKED`), sustained-threshold hysteresis (e.g., `30m` breach / `10m` recovery), recovery confirmation gating (`is_alert_delivered`), local JSON fallback when PostgreSQL is unreachable, and strict exclusion of noisy workstation alerts.
- **Independent Watchdog:** Monitors collector task health, log freshness, and `monitor_runs` staleness on an offset 5-minute schedule.

---

## Repository Structure

```text
proactive-it-monitoring/
├── config/
│   ├── monitoring.config.example.json   # Sample collector, threshold, n8n & remediation config
│   └── remediation.policies.json        # Centralized 24-policy safety & governance registry
├── docs/
│   ├── Architecture-And-Collision-Safety.md
│   ├── DEPLOYMENT-GUIDE.md
│   └── Phase1-GPO-Setup.md              # Least-privilege AD service account & WinRM GPO guide
├── n8n/
│   ├── wf1_critical_incident_notification.json
│   ├── wf2_recovery_notification.json
│   └── wf3_notification_health.json
├── portal/
│   ├── app/                             # FastAPI backend (config, db, dpapi, security, win_auth, routers/)
│   ├── static/                          # Zero-dependency ES-module SPA + custom SVG charts
│   ├── tests/test_portal_api.py         # Isolated FastAPI TestClient unit tests
│   ├── portal_config.example.json
│   └── requirements.txt
├── scripts/
│   ├── Invoke-ProactiveMonitor.ps1      # Core collector, predictive engine & policy remediation runner
│   ├── Invoke-MonitorWatchdog.ps1       # Independent collector & DB health watchdog
│   ├── Invoke-InfraDiscovery.ps1        # Read-only AD/WinRM inventory discovery helper
│   ├── Test-WinRMPilot.ps1              # Pilot Ping/WinRM verification tool
│   ├── Set-MonitorDbCredential.ps1      # DPAPI credential setup for collector
│   ├── Set-PortalDbCredential.ps1       # DPAPI credential setup for portal
│   ├── Set-N8nSecrets.ps1               # DPAPI token/secret generator for n8n integration
│   ├── Register-MonitorTasks.ps1        # Task Scheduler setup for Collector & Watchdog
│   ├── Register-PortalTask.ps1          # Venv, firewall & Task Scheduler setup for Portal
│   ├── Install-N8nServer.ps1            # Isolated portable Node.js + n8n installer
│   └── Deploy-MonitorUpdate.ps1         # SHA256-verified deployment & backup helper
├── sql/
│   ├── 001_init_monitoring_db.sql       # Core schema (devices, metrics, incidents, remediation_logs, settings)
│   ├── 002_roles_and_seed.sql           # Least-privilege collector role & initial device seed template
│   ├── 003_monitor_runs.sql             # Collector cycle history table
│   ├── 004_portal_role.sql              # Least-privilege portal role & incident audit columns
│   ├── 005_remediation_audit_fields.sql # Rich remediation audit statuses & atomic running lock index
│   ├── 006_remediation_policies.sql     # Policy registry & tamper audit tables (14 baseline policies)
│   ├── 007_phase10_client_policies.sql  # Expanded 24-policy client cleanup, self-heal & diagnostic rules
│   ├── 008_n8n_notification_outbox.sql  # Sustained metric windows, notification states & outbox
│   ├── 008_n8n_notification_outbox_rollback.sql
│   └── 009_portal_incident_delete.sql   # Optional bulk incident deletion grant for portal role
└── tests/
    └── Invoke-ProactiveMonitor.Tests.ps1 # Isolated Pester 3.4.0 test suite
```

---

## Quick Start

1. **Configure AD & WinRM GPO:** Follow [docs/Phase1-GPO-Setup.md](docs/Phase1-GPO-Setup.md) to create `svc_itmonitor`, `GRP_WinRM_Monitored`, and the firewall-restricted WinRM GPO.
2. **Initialize PostgreSQL 16:** Run `sql\001` through `sql\008` (and optionally `009`) in sequence as `postgres`. Update placeholder passwords/seed hosts in `002` before running.
3. **Create Local Configs & DPAPI Secrets:** Follow [docs/DEPLOYMENT-GUIDE.md](docs/DEPLOYMENT-GUIDE.md) to copy the `*.example.json` files and generate DPAPI credentials.
4. **Test in Dry-Run Mode:**
   ```powershell
   .\scripts\Invoke-ProactiveMonitor.ps1 -DryRun
   ```
5. **Register Tasks & Portal:** Run `scripts\Register-MonitorTasks.ps1` and `scripts\Register-PortalTask.ps1`.

---

## Running the Automated Tests (Isolated — Zero Production Impact)

### PowerShell Engine Tests (Pester 3.4.0+)
All database queries, event logs, WinRM calls, and file cleanups are mocked or isolated under `$env:TEMP`:
```powershell
Invoke-Pester .\tests\Invoke-ProactiveMonitor.Tests.ps1
```

### Portal FastAPI Tests
Uses an in-memory `FakeDbManager` and mocked AD authentication provider:
```powershell
cd portal
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python -m unittest discover -s tests -v
```
