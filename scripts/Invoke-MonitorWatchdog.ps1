<#
.SYNOPSIS
    Independent watchdog for Proactive IT Monitoring Engine (PowerShell 5.1).
.DESCRIPTION
    Runs independently of Invoke-ProactiveMonitor.ps1 via Task Scheduler (Proactive-ITMonitor-Watchdog).
    Checks:
      1. Scheduled task Proactive-ITMonitor state and last run result.
      2. Freshness and health of latest C:\ProactiveMonitor\logs\monitor_*.log.
      3. Latest successful monitor_runs record in PostgreSQL (flags stale if > StaleMinutes).
    Logs findings locally, writes Windows Application Event Log entries on failure/staleness,
    and records/resolves a monitoring_incidents entry on MON-SERVER without sending external alerts.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$TaskName = 'Proactive-ITMonitor',
    [int]$StaleMinutes = 10,
    [int]$StuckRunningMinutes = 5
)

$ErrorActionPreference = 'Stop'

if (-not $ConfigPath) {
    $configDir  = Join-Path (Split-Path $PSScriptRoot -Parent) 'config'
    $liveConfig = Join-Path $configDir 'monitoring.config.json'
    $exConfig   = Join-Path $configDir 'monitoring.config.example.json'
    $ConfigPath = if (Test-Path $liveConfig) { $liveConfig } else { $exConfig }
}

function Write-WatchdogEventLog {
    param(
        [string]$Message,
        [ValidateSet('Information', 'Warning', 'Error')]
        [string]$EntryType = 'Warning',
        [int]$EventId = 2101
    )
    try {
        $src = if ([System.Diagnostics.EventLog]::SourceExists('Proactive-ITMonitor-Watchdog')) {
            'Proactive-ITMonitor-Watchdog'
        } else {
            'Application'
        }
        [System.Diagnostics.EventLog]::WriteEntry($src, $Message, $EntryType, $EventId)
    } catch {}
}

function Write-WatchdogLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO',
        [string]$LogFile
    )
    $line = "{0} [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    if ($LogFile) {
        try {
            $dir = Split-Path $LogFile -Parent
            if ($dir -and -not (Test-Path $dir)) {
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
            }
            Add-Content -Path $LogFile -Value $line -ErrorAction Stop
        } catch {
            Write-WatchdogEventLog -Message "Watchdog log write failed: $($_.Exception.Message) | $line" -EntryType Warning -EventId 2102
        }
    }
}

function Get-WatchdogDbPassword {
    param([pscustomobject]$DbConfig)
    if ($DbConfig.PasswordEnvVar) {
        $envPass = [Environment]::GetEnvironmentVariable($DbConfig.PasswordEnvVar)
        if ($envPass) { return $envPass }
    }
    $passFile = if ($DbConfig.PSObject.Properties['PasswordFile'] -and $DbConfig.PasswordFile) {
        $DbConfig.PasswordFile
    } else {
        Join-Path (Split-Path $PSScriptRoot -Parent) 'secrets\pgpass_itmonitor.xml'
    }
    if ($passFile -and (Test-Path $passFile)) {
        $secretObj = Import-Clixml -Path $passFile
        $secStr = if ($secretObj -is [System.Management.Automation.PSCredential]) { $secretObj.Password } else { $secretObj }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secStr)
        try {
            return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    throw "Watchdog could not find DB password in env '$($DbConfig.PasswordEnvVar)' or '$passFile'."
}

function Invoke-WatchdogSql {
    param([pscustomobject]$DbConfig, [string]$Sql)
    if (-not (Test-Path $DbConfig.PsqlPath)) {
        throw "psql.exe not found at $($DbConfig.PsqlPath)"
    }
    $pgPass = Get-WatchdogDbPassword -DbConfig $DbConfig
    $wrappedSql = "SET statement_timeout = 10000;`n$Sql"
    $env:PGPASSWORD = $pgPass
    $env:PGCONNECT_TIMEOUT = '5'
    try {
        $res = $wrappedSql | & $DbConfig.PsqlPath `
            -h $DbConfig.Host `
            -p $DbConfig.Port `
            -U $DbConfig.Username `
            -d $DbConfig.DatabaseName `
            -v ON_ERROR_STOP=1 -w -q -t -A 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "psql failed ($LASTEXITCODE): $(($res | Out-String).Trim())"
        }
        [string[]]$outLines = @($res | ForEach-Object { "$_" } | Where-Object { $_.Trim() -ne '' })
        return ,$outLines
    } finally {
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
        Remove-Item Env:\PGCONNECT_TIMEOUT -ErrorAction SilentlyContinue
        $pgPass = $null
    }
}

function ConvertTo-SqlLiteral {
    param([string]$Value)
    if ($null -eq $Value -or $Value -eq '') { return 'NULL' }
    return "'" + ($Value -replace "'", "''") + "'"
}

function ConvertTo-SqlJsonb {
    param($Object)
    if ($null -eq $Object) { return 'NULL' }
    $json = ConvertTo-Json -InputObject $Object -Depth 5 -Compress
    return (ConvertTo-SqlLiteral $json) + '::jsonb'
}

function Get-WatchdogN8nSecret {
    param([pscustomobject]$N8nConfig)
    if (-not $N8nConfig) { return $null }
    if ($N8nConfig.PSObject.Properties['WebhookSecretEnvVar'] -and $N8nConfig.WebhookSecretEnvVar) {
        $envSec = [Environment]::GetEnvironmentVariable($N8nConfig.WebhookSecretEnvVar)
        if ($envSec) { return $envSec.Trim() }
    }
    $secFile = if ($N8nConfig.PSObject.Properties['WebhookSecretFile'] -and $N8nConfig.WebhookSecretFile) {
        $N8nConfig.WebhookSecretFile
    } else {
        Join-Path (Split-Path $PSScriptRoot -Parent) 'secrets\n8n_webhook_secret.xml'
    }
    if ($secFile -and (Test-Path $secFile)) {
        if ($secFile.EndsWith('.dpapi', [System.StringComparison]::OrdinalIgnoreCase)) {
            Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
            $protBytes = [System.IO.File]::ReadAllBytes($secFile)
            $plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
                $protBytes,
                $null,
                [System.Security.Cryptography.DataProtectionScope]::LocalMachine
            )
            return ([System.Text.Encoding]::UTF8.GetString($plainBytes)).Trim()
        }
        $secretObj = Import-Clixml -Path $secFile
        $secStr = if ($secretObj -is [System.Management.Automation.PSCredential]) { $secretObj.Password } else { $secretObj }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secStr)
        try { return ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)).Trim() } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    return $null
}

function Send-WatchdogN8nEvent {
    param(
        [pscustomobject]$Config,
        [hashtable]$Payload,
        [string]$LogFile
    )
    $n8n = if ($Config -and $Config.PSObject.Properties['N8n']) { $Config.N8n } else { $null }
    if (-not $n8n -or -not $n8n.Enabled) { return $false }
    $targetUrl = if ($Payload['event_kind'] -eq 'recovery_alert' -and $n8n.PSObject.Properties['RecoveryWebhookUrl'] -and $n8n.RecoveryWebhookUrl) {
        $n8n.RecoveryWebhookUrl
    } elseif ($n8n.PSObject.Properties['CriticalWebhookUrl'] -and $n8n.CriticalWebhookUrl) {
        $n8n.CriticalWebhookUrl
    } else { $n8n.WebhookUrl }
    if (-not $targetUrl -or $targetUrl -match 'YOUR_N8N_HOST') { return $false }
    $secret = Get-WatchdogN8nSecret -N8nConfig $n8n
    if (-not $secret) {
        Write-WatchdogLog -Level WARN -LogFile $LogFile -Message 'Watchdog n8n webhook secret not configured; skipping webhook push.'
        return $false
    }
    $timeout = if ($n8n.PSObject.Properties['TimeoutSeconds'] -and $n8n.TimeoutSeconds) { [int]$n8n.TimeoutSeconds } else { 10 }
    try {
        $json = $Payload | ConvertTo-Json -Depth 5 -Compress
        Invoke-RestMethod -Uri $targetUrl -Method Post -Headers @{ 'X-Monitor-Webhook-Secret' = $secret } -ContentType 'application/json' -Body $json -TimeoutSec $timeout | Out-Null
        return $true
    } catch {
        Write-WatchdogLog -Level WARN -LogFile $LogFile -Message "Watchdog n8n webhook push failed: $($_.Exception.Message)"
        return $false
    } finally { $secret = $null }
}

# --- Main Execution ---
$defaultLogDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'logs'
if (-not (Test-Path $defaultLogDir)) {
    New-Item -ItemType Directory -Path $defaultLogDir -Force | Out-Null
}
$logFile = Join-Path $defaultLogDir ("watchdog_{0}.log" -f (Get-Date -Format 'yyyyMMdd'))

$createdNew    = $false
$mutex         = New-Object System.Threading.Mutex($false, 'Global\ProactiveITMonitorWatchdogMutex', [ref]$createdNew)
$mutexAcquired = $false

try {
    try {
        $mutexAcquired = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $mutexAcquired = $true
    }
    if (-not $mutexAcquired) {
        Write-WatchdogLog -Level WARN -LogFile $logFile -Message 'Watchdog already running; skipping overlap.'
        exit 0
    }

    $config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
    $logDir = if ($config.Execution.LogDirectory) { $config.Execution.LogDirectory } else { $defaultLogDir }
    $logFile = Join-Path $logDir ("watchdog_{0}.log" -f (Get-Date -Format 'yyyyMMdd'))

    $issues = New-Object System.Collections.Generic.List[string]
    $details = @{}

    # 1. Check Scheduled Task state
    try {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
        $details['task_state'] = $task.State.ToString()
        $details['last_task_result'] = $info.LastTaskResult
        $details['last_task_run'] = if ($info.LastRunTime -and $info.LastRunTime.Year -gt 1999) { $info.LastRunTime.ToString('o') } else { $null }

        if ($task.State -eq 'Disabled') {
            $issues.Add("Scheduled task '$TaskName' is Disabled.")
        }
        if ($info.LastRunTime -and $info.LastRunTime.Year -gt 1999 -and $info.LastTaskResult -ne 0 -and $info.LastTaskResult -ne 267009) {
            $issues.Add("Scheduled task '$TaskName' last exited with code $($info.LastTaskResult).")
        }
    } catch {
        $issues.Add("Scheduled task '$TaskName' check failed: $($_.Exception.Message)")
    }

    # 2. Check latest monitor_*.log file
    $latestLog = Get-ChildItem -Path $logDir -Filter 'monitor_*.log' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $latestLog) {
        $issues.Add("No monitor_*.log files found in '$logDir'.")
    } else {
        $logAgeMin = [math]::Round(((Get-Date) - $latestLog.LastWriteTime).TotalMinutes, 1)
        $details['latest_log'] = $latestLog.Name
        $details['latest_log_age_min'] = $logAgeMin
        if ($logAgeMin -gt $StaleMinutes) {
            $issues.Add("Latest monitor log '$($latestLog.Name)' is $logAgeMin min old (> $StaleMinutes min).")
        }
        $tail = Get-Content -Path $latestLog.FullName -Tail 15 -ErrorAction SilentlyContinue
        if ($tail -match '\[ERROR\]') {
            $lastErr = ($tail | Where-Object { $_ -match '\[ERROR\]' } | Select-Object -Last 1)
            $details['latest_log_error'] = $lastErr
        }
    }

    # 3. Check PostgreSQL monitor_runs table independently
    $dbReachable = $false
    if ($config.Database.Enabled) {
        try {
            $lastSuccessRows = Invoke-WatchdogSql -DbConfig $config.Database -Sql @"
SELECT id || '|' || COALESCE(ROUND(EXTRACT(EPOCH FROM (NOW() - finished_at)) / 60.0, 1)::text, '999999') || '|' || status
FROM monitor_runs
WHERE status IN ('success', 'partial') AND finished_at IS NOT NULL
ORDER BY finished_at DESC
LIMIT 1;
"@
            $dbReachable = $true
            if (-not $lastSuccessRows -or $lastSuccessRows.Count -eq 0) {
                $issues.Add('No completed monitor_runs records found in PostgreSQL.')
            } else {
                $parts = "$($lastSuccessRows[0])" -split '\|'
                $runAgeMin = [double]$parts[1]
                $details['last_success_run_id'] = [long]$parts[0]
                $details['last_success_age_min'] = $runAgeMin
                $details['last_success_status'] = $parts[2]
                if ($runAgeMin -gt $StaleMinutes) {
                    $issues.Add("Last successful monitor_runs entry (#$($parts[0])) was $runAgeMin min ago (> $StaleMinutes min).")
                }
            }

            $stuckRows = Invoke-WatchdogSql -DbConfig $config.Database -Sql @"
SELECT id || '|' || ROUND(EXTRACT(EPOCH FROM (NOW() - started_at)) / 60.0, 1)::text
FROM monitor_runs
WHERE status = 'running'
  AND started_at < NOW() - ($StuckRunningMinutes * INTERVAL '1 minute')
  AND started_at >= COALESCE((SELECT MAX(finished_at) FROM monitor_runs WHERE status IN ('success', 'partial')), '1970-01-01'::timestamptz)
ORDER BY started_at DESC
LIMIT 1;
"@
            if ($stuckRows -and $stuckRows.Count -gt 0) {
                $sp = "$($stuckRows[0])" -split '\|'
                $issues.Add("monitor_runs #$($sp[0]) has been stuck in 'running' state for $($sp[1]) min.")
            }

            $latestRunRows = Invoke-WatchdogSql -DbConfig $config.Database -Sql @"
SELECT id || '|' || status || '|' || COALESCE(error_message, '')
FROM monitor_runs
ORDER BY started_at DESC
LIMIT 1;
"@
            if ($latestRunRows -and $latestRunRows.Count -gt 0) {
                $lp = "$($latestRunRows[0])" -split '\|', 3
                if ($lp[1] -eq 'failed') {
                    $issues.Add("Latest monitor_runs #$($lp[0]) failed: $($lp[2])")
                }
            }
        } catch {
            $issues.Add("Watchdog DB check failed: $($_.Exception.Message)")
        }
    }

    $n8nCfg = if ($config.PSObject.Properties['N8n']) { $config.N8n } else { $null }
    $confirmEngineFailCycles = if ($n8nCfg -and $n8nCfg.PSObject.Properties['ConfirmEngineFailureCycles'] -and $n8nCfg.ConfirmEngineFailureCycles) { [int]$n8nCfg.ConfirmEngineFailureCycles } else { 2 }
    $critStaleMins = if ($n8nCfg -and $n8nCfg.PSObject.Properties['CriticalStaleMinutes'] -and $n8nCfg.CriticalStaleMinutes) { [int]$n8nCfg.CriticalStaleMinutes } else { 15 }
    $portalUrl = if ($n8nCfg -and $n8nCfg.PSObject.Properties['PortalUrl'] -and $n8nCfg.PortalUrl) { "$($n8nCfg.PortalUrl)" } else { 'http://10.0.0.10:8080/' }
    $notifMode = if ($n8nCfg -and $n8nCfg.PSObject.Properties['Mode'] -and $n8nCfg.Mode) { "$($n8nCfg.Mode)".ToLowerInvariant() } else { 'test' }
    $wdStatePath = Join-Path $logDir 'watchdog_health_state.json'
    $wdState = [ordered]@{ ConsecutiveFailures = 0; RecoveryAttempted = $false; AlertSent = $false; FirstFailedAt = $null }
    if (Test-Path $wdStatePath) {
        try {
            $loadedWd = Get-Content -Path $wdStatePath -Raw | ConvertFrom-Json
            if ($loadedWd) {
                $wdState.ConsecutiveFailures = [int]$loadedWd.ConsecutiveFailures
                $wdState.RecoveryAttempted   = [bool]$loadedWd.RecoveryAttempted
                $wdState.AlertSent           = [bool]$loadedWd.AlertSent
                $wdState.FirstFailedAt       = $loadedWd.FirstFailedAt
            }
        } catch {}
    }

    if ($issues.Count -gt 0) {
        $wdState.ConsecutiveFailures++
        if (-not $wdState.FirstFailedAt) { $wdState.FirstFailedAt = ([datetime]::UtcNow).ToString('o') }

        # Attempt safe watchdog recovery once if scheduled task is Ready (not Disabled/Running)
        $recoveryStatus = 'not_attempted'
        if ($details['task_state'] -eq 'Ready') {
            try {
                Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
                $wdState.RecoveryAttempted = $true
                $recoveryStatus = 'recovery_triggered'
                $details['watchdog_recovery'] = 'triggered'
            } catch {
                $wdState.RecoveryAttempted = $true
                $recoveryStatus = "recovery_failed: $($_.Exception.Message)"
                $details['watchdog_recovery'] = $recoveryStatus
            }
        } elseif ($details['task_state'] -eq 'Disabled') {
            $recoveryStatus = 'task_disabled'
            $details['watchdog_recovery'] = $recoveryStatus
        }

        $summary = "Monitoring engine stale/unhealthy: " + ($issues -join ' | ')
        Write-WatchdogLog -Level ERROR -LogFile $logFile -Message $summary
        Write-WatchdogEventLog -Message $summary -EntryType Error -EventId 2101

        $incId = 0L
        $hasOutboxTables = $false
        if ($dbReachable) {
            $detailsJson = ($details | ConvertTo-Json -Depth 4 -Compress)
            $incSql = @"
INSERT INTO monitoring_incidents (
    device_id, incident_type, severity, status, summary, details,
    first_detected_at, last_detected_at, occurrence_count
)
SELECT id, 'monitor_engine_stale', 'critical', 'open',
    $(ConvertTo-SqlLiteral $summary),
    $(ConvertTo-SqlLiteral $detailsJson)::jsonb,
    NOW(), NOW(), 1
FROM monitored_devices
WHERE UPPER(computer_name) = UPPER($(ConvertTo-SqlLiteral $env:COMPUTERNAME))
ON CONFLICT (device_id, incident_type) WHERE status = 'open'
DO UPDATE SET
    severity = EXCLUDED.severity,
    summary = EXCLUDED.summary,
    details = EXCLUDED.details,
    last_detected_at = NOW(),
    occurrence_count = monitoring_incidents.occurrence_count + 1
RETURNING id;
"@
            try {
                $incRows = @(Invoke-WatchdogSql -DbConfig $config.Database -Sql $incSql)
                if ($incRows.Count -gt 0) { $incId = [long]$incRows[0] }
                $tblCnt = @(Invoke-WatchdogSql -DbConfig $config.Database -Sql "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('notification_states','notification_outbox');")
                $hasOutboxTables = ($tblCnt.Count -gt 0 -and [int]$tblCnt[0] -ge 2)
            } catch {
                Write-WatchdogLog -Level WARN -LogFile $logFile -Message "Failed to record watchdog incident in DB: $($_.Exception.Message)"
            }
        }

        # Distinguish genuine engine/recovery failure from a single delayed cycle
        $ageExceedsCritical = ($details.ContainsKey('last_success_age_min') -and [double]$details['last_success_age_min'] -ge $critStaleMins) -or ($details.ContainsKey('latest_log_age_min') -and [double]$details['latest_log_age_min'] -ge $critStaleMins)
        $genuineFailure = ($wdState.ConsecutiveFailures -ge $confirmEngineFailCycles) -and ($ageExceedsCritical -or $details['task_state'] -eq 'Disabled' -or $recoveryStatus -match 'failed')

        if ($genuineFailure -and -not $wdState.AlertSent) {
            $engCat = if ($dbReachable) { 'monitoring_engine_down' } else { 'monitoring_db_unavailable' }
            $engTitle = if ($dbReachable) { 'Monitoring Engine Stopped and Watchdog Recovery Failed' } else { 'Monitoring Database (proactive_monitor) Unavailable' }
            $fp = "system:watchdog:$engCat"
            $subj = $(if ($notifMode -eq 'test') { '[TEST] ' } else { '' }) + "[CRITICAL] $($env:COMPUTERNAME) - $engTitle"
            $payload = @{
                event_kind           = 'critical_alert'
                incident_fingerprint = $fp
                category             = $engCat
                severity             = 'critical'
                mode                 = $notifMode
                incident_title       = $engTitle
                computer_name        = $env:COMPUTERNAME
                ip_address           = $config.Environment.MonitoringServerIP
                device_type          = 'server'
                incident_type        = if ($dbReachable) { 'monitor_engine_stale' } else { 'monitoring_db_unavailable' }
                incident_id          = if ($incId -gt 0) { $incId } else { $null }
                detected_at          = $wdState.FirstFailedAt
                status               = 'Active'
                description          = "$summary (Recovery status: $recoveryStatus, Consecutive failures: $($wdState.ConsecutiveFailures))"
                required_action      = 'Inspect Proactive-ITMonitor scheduled task, collector logs, and PostgreSQL on MON-SERVER.'
                portal_url           = $portalUrl
                subject              = $subj
            }
            if ($dbReachable -and $hasOutboxTables) {
                $tok = [guid]::NewGuid().ToString('N').Substring(0, 12)
                $dKey = "alert:${fp}:${tok}"
                $incIdSql = if ($incId -gt 0) { "$incId" } else { 'NULL' }
                $obSql = @"
WITH st AS (
    INSERT INTO notification_states (
        incident_fingerprint, incident_id, computer_name, device_type, incident_type, category, severity,
        lifecycle_state, is_alert_delivered, active_cycle_token, first_detected_at, last_detected_at, updated_at
    ) VALUES (
        $(ConvertTo-SqlLiteral $fp), $incIdSql, $(ConvertTo-SqlLiteral $env:COMPUTERNAME), 'server', 'monitor_engine_stale', 'monitoring_engine_down', 'critical',
        'pending_alert', FALSE, $(ConvertTo-SqlLiteral $tok), $(ConvertTo-SqlLiteral $wdState.FirstFailedAt)::timestamptz, NOW(), NOW()
    )
    ON CONFLICT (incident_fingerprint) DO UPDATE SET
        last_detected_at = NOW(),
        lifecycle_state = CASE WHEN notification_states.lifecycle_state IN ('recovered','suppressed') THEN 'pending_alert' ELSE notification_states.lifecycle_state END,
        is_alert_delivered = CASE WHEN notification_states.lifecycle_state IN ('recovered','suppressed') THEN FALSE ELSE notification_states.is_alert_delivered END,
        active_cycle_token = CASE WHEN notification_states.lifecycle_state IN ('recovered','suppressed') THEN EXCLUDED.active_cycle_token ELSE notification_states.active_cycle_token END,
        updated_at = NOW()
    RETURNING id, active_cycle_token
)
INSERT INTO notification_outbox (
    notification_state_id, event_kind, incident_fingerprint, dedup_key,
    incident_id, computer_name, ip_address, device_type, incident_type, category, severity, subject, payload, delivery_status, max_attempts
)
SELECT st.id, 'critical_alert', $(ConvertTo-SqlLiteral $fp), ('alert:' || $(ConvertTo-SqlLiteral $fp) || ':' || st.active_cycle_token),
    $incIdSql, $(ConvertTo-SqlLiteral $env:COMPUTERNAME), $(ConvertTo-SqlLiteral $config.Environment.MonitoringServerIP), 'server',
    'monitor_engine_stale', 'monitoring_engine_down', 'critical', $(ConvertTo-SqlLiteral $subj), $(ConvertTo-SqlJsonb $payload), 'pending', 5
FROM st
ON CONFLICT (dedup_key) DO NOTHING
RETURNING id;
"@
                try {
                    $obRows = @(Invoke-WatchdogSql -DbConfig $config.Database -Sql $obSql)
                    if ($obRows.Count -gt 0) { $payload['outbox_id'] = [long]$obRows[0] }
                } catch {}
            } else {
                $payload['fallback_direct'] = $true
            }
            $pushed = Send-WatchdogN8nEvent -Config $config -Payload $payload -LogFile $logFile
            if ($pushed -or ($dbReachable -and $hasOutboxTables)) { $wdState.AlertSent = $true }
        }
        try { ($wdState | ConvertTo-Json -Depth 3) | Set-Content -Path $wdStatePath -Encoding UTF8 -Force } catch {}
        exit 1
    } else {
        $okMsg = "Watchdog OK: Task=$($details['task_state']), LastSuccessAgeMin=$($details['last_success_age_min']), LogAgeMin=$($details['latest_log_age_min'])."
        Write-WatchdogLog -Level INFO -LogFile $logFile -Message $okMsg

        $hasOutboxTables = $false
        if ($dbReachable) {
            $resSql = @"
UPDATE monitoring_incidents mi
SET status = 'resolved', resolved_at = NOW()
FROM monitored_devices md
WHERE mi.device_id = md.id
  AND UPPER(md.computer_name) = UPPER($(ConvertTo-SqlLiteral $env:COMPUTERNAME))
  AND mi.incident_type = 'monitor_engine_stale'
  AND mi.status = 'open';
"@
            try {
                Invoke-WatchdogSql -DbConfig $config.Database -Sql $resSql | Out-Null
                $tblCnt = @(Invoke-WatchdogSql -DbConfig $config.Database -Sql "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('notification_states','notification_outbox');")
                $hasOutboxTables = ($tblCnt.Count -gt 0 -and [int]$tblCnt[0] -ge 2)
            } catch {}
        }

        if ($wdState.AlertSent) {
            $recIso = ([datetime]::UtcNow).ToString('o')
            $durMin = if ($wdState.FirstFailedAt) { [math]::Round(([datetime]::Parse($recIso).ToUniversalTime() - [datetime]::Parse($wdState.FirstFailedAt).ToUniversalTime()).TotalMinutes, 1) } else { 0 }
            $recSubj = $(if ($notifMode -eq 'test') { '[TEST] ' } else { '' }) + "[RECOVERED] $($env:COMPUTERNAME) - Monitoring Engine Restored"
            $recPayload = @{
                event_kind             = 'recovery_alert'
                incident_fingerprint   = 'system:watchdog:monitoring_engine_down'
                category               = 'monitoring_engine_down'
                severity               = 'info'
                mode                   = $notifMode
                incident_title         = 'Monitoring Engine Restored'
                computer_name          = $env:COMPUTERNAME
                ip_address             = $config.Environment.MonitoringServerIP
                device_type            = 'server'
                incident_type          = 'monitor_engine_stale'
                detected_at            = $wdState.FirstFailedAt
                recovered_at           = $recIso
                total_duration_minutes = $durMin
                is_alert_delivered     = $true
                status                 = 'Recovered'
                portal_url             = $portalUrl
                subject                = $recSubj
            }
            $shouldSendRec = $true
            if ($dbReachable -and $hasOutboxTables) {
                $recObSql = @"
WITH st AS (
    UPDATE notification_states
    SET lifecycle_state = CASE WHEN is_alert_delivered THEN 'pending_recovery' ELSE 'suppressed' END,
        recovered_at = NOW(),
        updated_at = NOW()
    WHERE incident_fingerprint = 'system:watchdog:monitoring_engine_down'
      AND lifecycle_state IN ('pending_alert', 'alert_sent', 'alert_failed')
    RETURNING id, is_alert_delivered, active_cycle_token
)
INSERT INTO notification_outbox (
    notification_state_id, event_kind, incident_fingerprint, dedup_key,
    computer_name, ip_address, device_type, incident_type, category, severity, subject, payload, delivery_status, max_attempts
)
SELECT st.id, 'recovery_alert', 'system:watchdog:monitoring_engine_down', ('recovery:system:watchdog:monitoring_engine_down:' || st.active_cycle_token),
    $(ConvertTo-SqlLiteral $env:COMPUTERNAME), $(ConvertTo-SqlLiteral $config.Environment.MonitoringServerIP), 'server',
    'monitor_engine_stale', 'monitoring_engine_down', 'info', $(ConvertTo-SqlLiteral $recSubj), $(ConvertTo-SqlJsonb $recPayload), 'pending', 5
FROM st
WHERE st.is_alert_delivered = TRUE
ON CONFLICT (dedup_key) DO NOTHING
RETURNING id;
"@
                try {
                    $recRows = @(Invoke-WatchdogSql -DbConfig $config.Database -Sql $recObSql)
                    if ($recRows.Count -gt 0) {
                        $recPayload['outbox_id'] = [long]$recRows[0]
                    } else {
                        $shouldSendRec = $false
                    }
                } catch {}
            } else {
                $recPayload['fallback_direct'] = $true
            }
            if ($shouldSendRec) {
                Send-WatchdogN8nEvent -Config $config -Payload $recPayload -LogFile $logFile | Out-Null
            }
        }
        $wdState.ConsecutiveFailures = 0
        $wdState.RecoveryAttempted = $false
        $wdState.AlertSent = $false
        $wdState.FirstFailedAt = $null
        try { ($wdState | ConvertTo-Json -Depth 3) | Set-Content -Path $wdStatePath -Encoding UTF8 -Force } catch {}
    }

    # Log retention cleanup (14 days)
    $cutoff = (Get-Date).AddDays(-([int]$config.Execution.LogRetentionDays))
    Get-ChildItem -Path $logDir -Filter 'watchdog_*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $cutoff } |
        Remove-Item -Force -ErrorAction SilentlyContinue
} catch {
    $errMsg = "Watchdog unhandled error: $($_.Exception.Message)"
    Write-WatchdogLog -Level ERROR -LogFile $logFile -Message $errMsg
    Write-WatchdogEventLog -Message $errMsg -EntryType Error -EventId 2103
    exit 1
} finally {
    if ($mutexAcquired) {
        try { $mutex.ReleaseMutex() } catch {}
    }
    $mutex.Dispose()
}
