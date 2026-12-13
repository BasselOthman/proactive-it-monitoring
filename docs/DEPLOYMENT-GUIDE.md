# Deployment & Operations Guide

Step-by-step reference for deploying **Proactive IT Monitoring** in a Windows Server / Active Directory domain environment.

---

## 1. Prerequisites

- **Monitoring Server:** Windows Server 2019/2022 (domain-joined, PowerShell 5.1+)
- **Database:** PostgreSQL 16 (`psql.exe` available on the monitoring server)
- **Portal Runtime:** Python 3.10+ (`venv` created under `C:\ProactiveMonitor\portal\.venv`)
- **Alerting (Optional):** Node.js LTS + `n8n` (installed in isolation via `scripts\Install-N8nServer.ps1`) and an SMTP relay
- **Active Directory:** A standard Domain User service account (`CORP\svc_itmonitor`) and security group (`GRP_WinRM_Monitored`) configured per [Phase1-GPO-Setup.md](Phase1-GPO-Setup.md)

---

## 2. Database Setup (PostgreSQL 16)

Run migrations **in order** as PostgreSQL superuser (`postgres`):

1. `sql\001_init_monitoring_db.sql` — Creates `proactive_monitor` database and core tables.
2. `sql\002_roles_and_seed.sql` — *(Edit `'CHANGE_ME_STRONG_PASSWORD'` and seed hostnames first!)* Creates `itmonitor_app` and seeds initial devices.
3. `sql\003_monitor_runs.sql` — Adds `monitor_runs` cycle tracking.
4. `sql\004_portal_role.sql` — Creates `itmonitor_portal` role (set password interactively via `\password itmonitor_portal` in `psql`).
5. `sql\005_remediation_audit_fields.sql` — Adds structured remediation audit columns and concurrent `'running'` lock index.
6. `sql\006_remediation_policies.sql` — Creates `remediation_policies` & `remediation_policy_audit` and seeds the baseline 14 policies.
7. `sql\007_phase10_client_policies.sql` — Expands registry to 24 policies (client safe cleanup + collector self-heal + diagnostic/prohibited controls).
8. `sql\008_n8n_notification_outbox.sql` — Adds `sustained_metric_windows`, `notification_states`, `notification_outbox`, and `notification_health_events`.
9. `sql\009_portal_incident_delete.sql` — *(Optional)* Grants `DELETE` on `monitoring_incidents` to `itmonitor_portal` for bulk cleanup.

---

## 3. Configuration & DPAPI Secrets

1. Copy `config\monitoring.config.example.json` → `C:\ProactiveMonitor\config\monitoring.config.json` and customize `Environment`, `Database`, `Thresholds`, and `LocalServerChecks`. Keep `Execution.DryRun = true` and `AutoRemediation.Enabled = false` for initial verification.
2. Copy `portal\portal_config.example.json` → `C:\ProactiveMonitor\portal\portal_config.json` and set your `Domain`, `DomainFQDN`, `AllowedAdGroups`, and `PolicyAdminGroups`.
3. Store DPAPI-encrypted database credentials:
   - Run `scripts\Set-MonitorDbCredential.ps1` **as `CORP\svc_itmonitor`** to create `secrets\pgpass_itmonitor.xml`.
   - Run `scripts\Set-PortalDbCredential.ps1` **as Administrator** to create `portal\secrets\pgpass_portal.dpapi`.
4. If enabling n8n email notifications, run `scripts\Set-N8nSecrets.ps1` **as Administrator** to generate DPAPI-protected webhook/API tokens.

---

## 4. Register Scheduled Tasks

Run in an elevated PowerShell prompt on the monitoring server:

```powershell
# Register 5-minute Collector and Watchdog tasks (prompts for CORP\svc_itmonitor password)
.\scripts\Register-MonitorTasks.ps1

# Create isolated venv, install portal dependencies, configure firewall, and register Portal task
.\scripts\Register-PortalTask.ps1 -LanSubnet '10.0.0.0/24'
```

*(Note: Ensure `portal\requirements.txt` dependencies are installed into `.venv`.)*

---

## 5. Optional n8n Email Alerting Setup

1. Install isolated portable Node.js + n8n:
   ```powershell
   .\scripts\Install-N8nServer.ps1 -FromEmail 'alerts@example.com' -AlertRecipients 'it-alerts@example.com' -LanSubnet '10.0.0.0/24'
   ```
2. Import `n8n\wf1_critical_incident_notification.json`, `wf2_recovery_notification.json`, and `wf3_notification_health.json` in the n8n UI (`http://<MON-SERVER>:5678`).
3. Create the two HTTP Header Auth credentials (`X-Monitor-Webhook-Secret`, `X-Monitor-Notify-Token`) using the tokens from `Set-N8nSecrets.ps1`, plus your SMTP credential, then activate all 3 workflows.
4. Enable `N8n.Enabled = true` in `monitoring.config.json` and `Notifications.Enabled = true` in `portal_config.json` (start with `"Mode": "test"` to verify `[TEST]` delivery before switching to `"production"`).
