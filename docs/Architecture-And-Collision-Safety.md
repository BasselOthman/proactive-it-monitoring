# Architecture & Collision-Safety Design

This document describes the end-to-end architecture of **Proactive IT Monitoring** (`C:\ProactiveMonitor\` on `MON-SERVER` / `10.0.0.10`) and the engineering boundaries that prevent interference with co-hosted applications, Active Directory, and employee workstations.

---

## 1. End-to-End Architecture

```mermaid
flowchart LR
    DC["DC-01.corp.example.com<br/>(Domain Controller)<br/>- GPO: Proactive - WinRM Monitoring<br/>- Group: GRP_WinRM_Monitored<br/>- Account: CORP\\svc_itmonitor"]
    PCs["Managed Workstations & Laptops<br/>WinRM (5985) open ONLY to MON-SERVER<br/>Silent, passive Session 0 checks"]
    MON["MON-SERVER (10.0.0.10)<br/>- Collector + Watchdog (PowerShell 5.1, every 5 min)<br/>- FastAPI Portal (.venv on TCP 8080, LAN-only)"]
    PG[("PostgreSQL 16 (:5432)<br/>DB: proactive_monitor<br/>Roles: itmonitor_app, itmonitor_portal")]
    N8N["n8n Workflows (:5678)<br/>Email-only Critical & Recovery Alerts"]
    APP["Optional Co-Hosted App<br/>(e.g. port 8000 / companion_app_db)<br/>COMPLETELY ISOLATED"]

    MON -- "1. Async Ping + WinRM (Kerberos, 5985)" --> PCs
    MON -- "2. Read-only Local & DC Checks" --> DC
    MON -- "3. 127.0.0.1:5432" --> PG
    MON -- "4. Authenticated Outbox + Webhooks" --> N8N
    N8N -- "5. Claim/Ack (FOR UPDATE SKIP LOCKED)" --> MON
    APP -. "Shares host only; isolated venv, port, DB & task" .- PG
```

---

## 2. Core Modules

| Module | Purpose | Key Files |
|---|---|---|
| **1. AD & WinRM Transport** | Enables WinRM via security-filtered GPO scoped to `GRP_WinRM_Monitored`, firewall restricted to `MON-SERVER` IP | [Phase1-GPO-Setup.md](Phase1-GPO-Setup.md), [Test-WinRMPilot.ps1](../scripts/Test-WinRMPilot.ps1) |
| **2. Database Layer** | Dedicated PostgreSQL 16 DB (`proactive_monitor`) with 12 tables, additive migrations (`001`–`009`), least-privilege roles (`itmonitor_app`, `itmonitor_portal`), and `FOR UPDATE SKIP LOCKED` outbox queuing | [sql/001_init_monitoring_db.sql](../sql/001_init_monitoring_db.sql) .. [sql/009_portal_incident_delete.sql](../sql/009_portal_incident_delete.sql) |
| **3. Health & Predictive Engine** | Async ICMP + TCP `5985` reachability, bounded WinRM (`ThrottleLimit=10`) CPU/RAM/`C:`/Spooler/service metrics, and bounded `System` Event Log predictive/crash detection (`precrash_*`, `unexpected_bsod`, `unexpected_power_loss`) | [Invoke-ProactiveMonitor.ps1](../scripts/Invoke-ProactiveMonitor.ps1), [monitoring.config.example.json](../config/monitoring.config.example.json) |
| **4. Independent Watchdog** | Checks collector scheduled task state, log freshness, and `monitor_runs` timestamps; attempts safe task recovery and logs/alerts on outages | [Invoke-MonitorWatchdog.ps1](../scripts/Invoke-MonitorWatchdog.ps1), [Register-MonitorTasks.ps1](../scripts/Register-MonitorTasks.ps1) |
| **5. FastAPI Web Portal** | Overview, Devices, Device Details (`1h`/`24h`/`7d`/`30d` SVG charts), Incidents (ack/resolve/bulk delete), Policy Registry & Audit, AD `LogonUserW` + HMAC-SHA256 `HttpOnly` sessions + CSRF | [portal/app/main.py](../portal/app/main.py), [Register-PortalTask.ps1](../scripts/Register-PortalTask.ps1) |
| **6. Autonomous Policy Engine & Alerting** | 24-policy registry (`APPROVED_AUTONOMOUS`, `DISABLED_PENDING_REVIEW`, `DIAGNOSTIC_ONLY`, `PROHIBITED`), permanent server/DC exclusion (`Test-RemediationDeviceSafety`), immutable safety ceilings, TOCTOU/lock/owner guards, atomic `'running'` DB locks, and n8n email outbox | [remediation.policies.json](../config/remediation.policies.json), [n8n/](../n8n/wf1_critical_incident_notification.json) |

---

## 3. Collision-Safety Boundaries

### Host & Co-Hosted App Isolation
- **Isolated Runtime:** The collector runs in built-in PowerShell 5.1 with zero listening ports; the portal runs in its own `.venv` on TCP `8080` behind a LAN-only firewall rule (`10.0.0.0/24`); `n8n` runs in an isolated portable Node.js directory on TCP `5678`.
- **Database & Role Isolation:** `proactive_monitor` uses dedicated roles (`itmonitor_app`, `itmonitor_portal`) with zero privileges on any other PostgreSQL database. Critical infrastructure services (`postgresql-x64-16`, `NTDS`, `DNS`, `ADWS`, `Netlogon`) are permanently listed in `NeverTouchServices`.
- **DPAPI Credential Protection:** Database passwords, session keys, and n8n tokens are encrypted via Windows DPAPI (`CryptProtectData` / `Export-Clixml`) with strict NTFS ACLs.

### Active Directory & Workstation Safety
- **Zero OU/GPO Disruption:** Computer accounts stay in their existing OUs; GPO uses Security Filtering on `GRP_WinRM_Monitored`.
- **Fail-Closed Server Exclusion:** `Test-RemediationDeviceSafety` permanently blocks `MonitoringServer`, `DomainController`, `LOCALHOST`, `127.0.0.1`, `::1`, `server`/`dc` classifications, Windows Server OS strings, and unknown/unverified OS metadata before any allowlist or WinRM execution.
- **Immutable Policy Ceilings:** Both PowerShell (`Get-ImmutablePolicySafetyCeiling`) and the Portal API clamp `PROHIB-*` and `DIAG-*` policies regardless of JSON or database edits, and policy mutations always require an authenticated `Domain Admins` session + CSRF token.
- **Emergency Kill-Switches:** Set `AutoRemediation.Enabled = false` in `monitoring.config.json` and `remediation_enabled = 'false'` in `monitoring_settings`, or disable individual policies in the Portal Policy Registry.
