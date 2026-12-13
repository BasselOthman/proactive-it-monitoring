<#
.SYNOPSIS
    Proactive IT Monitoring & Safe Auto-Remediation Engine (PowerShell 5.1).
.DESCRIPTION
    Designed to run on MON-SERVER (10.0.0.10) via Task Scheduler every 5 minutes.
    Completely isolated from the Ticketing Python app (port 8000) and AD structure:
      - No listening ports opened; no Python packages modified.
      - Uses a separate PostgreSQL database (proactive_monitor) via psql.exe.
      - Deduplicates open incidents and auto-resolves them when checks recover.
      - Supports -DryRun for safe inspection before enabling DB writes, n8n, or remediation.
.EXAMPLE
    .\Invoke-ProactiveMonitor.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$DryRun,
    [System.Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'

if (-not $ConfigPath) {
    $configDir  = Join-Path (Split-Path $PSScriptRoot -Parent) 'config'
    $liveConfig = Join-Path $configDir 'monitoring.config.json'
    $exConfig   = Join-Path $configDir 'monitoring.config.example.json'
    $ConfigPath = if (Test-Path $liveConfig) { $liveConfig } else { $exConfig }
}

$script:DevicesChecked  = 0
$script:IncidentsOpened = 0
$script:TargetErrors    = 0

function Write-MonitorLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'ACTION')]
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
            Write-MonitorEventLog -Message "Failed to write monitor log ($LogFile): $($_.Exception.Message) | Original: $line" -EntryType Warning -EventId 2002
        }
    }
}

function Write-MonitorEventLog {
    param(
        [string]$Message,
        [ValidateSet('Information', 'Warning', 'Error')]
        [string]$EntryType = 'Error',
        [int]$EventId = 2001,
        [string]$Source = 'Proactive-ITMonitor'
    )
    try {
        $targetSource = if ([System.Diagnostics.EventLog]::SourceExists($Source)) { $Source } else { 'Application' }
        [System.Diagnostics.EventLog]::WriteEntry($targetSource, $Message, $EntryType, $EventId)
    } catch {
        # Best-effort fallback; never crash the monitoring script on EventLog failure
    }
}

function Test-FastPing {
    param(
        [string]$ComputerName,
        [int]$TimeoutMs = 1000
    )
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        $reply = $ping.Send($ComputerName, $TimeoutMs)
        return ($null -ne $reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
    } catch {
        return $false
    } finally {
        $ping.Dispose()
    }
}

function Test-IsShiftActive {
    param([pscustomobject]$ScheduleConfig)
    $now = Get-Date
    if ($ScheduleConfig.ShiftDays -notcontains $now.DayOfWeek.ToString()) {
        return $false
    }
    $start = [datetime]::ParseExact($ScheduleConfig.ShiftStartLocal, 'HH:mm', $null).TimeOfDay
    $end   = [datetime]::ParseExact($ScheduleConfig.ShiftEndLocal, 'HH:mm', $null).TimeOfDay
    return ($now.TimeOfDay -ge $start -and $now.TimeOfDay -le $end)
}

function Test-TcpPort {
    param(
        [string]$ComputerName,
        [int]$Port = 5985,
        [int]$TimeoutMs = 1500
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($ComputerName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return $false
        }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Test-TargetsReachability {
    param(
        [string[]]$ComputerNames,
        [int]$PingTimeoutMs = 1000,
        [int]$TcpPort = 5985,
        [int]$TcpTimeoutMs = 1500,
        [int]$BatchSize = 25
    )
    $map = @{}
    if (-not $ComputerNames -or $ComputerNames.Count -eq 0) { return $map }
    $ptrCache = @{}

    for ($offset = 0; $offset -lt $ComputerNames.Count; $offset += $BatchSize) {
        $end = [math]::Min($offset + $BatchSize - 1, $ComputerNames.Count - 1)
        $batch = $ComputerNames[$offset..$end]
        $probes = @()
        try {
            foreach ($name in $batch) {
                $ping = New-Object System.Net.NetworkInformation.Ping
                $client = New-Object System.Net.Sockets.TcpClient
                $pingTask = $null
                $tcpIar = $null
                try { $pingTask = $ping.SendPingAsync($name, $PingTimeoutMs) } catch {}
                try { $tcpIar = $client.BeginConnect($name, $TcpPort, $null, $null) } catch {}
                $probes += [pscustomobject]@{
                    Name     = $name
                    Ping     = $ping
                    PingTask = $pingTask
                    Client   = $client
                    TcpIar   = $tcpIar
                }
            }

            $deadline = (Get-Date).AddMilliseconds([math]::Max($PingTimeoutMs, $TcpTimeoutMs) + 100)
            foreach ($p in $probes) {
                $pingOk = $false
                $resolvedIp = $null
                if ($p.PingTask) {
                    $remMs = [math]::Max(1, [int]($deadline - (Get-Date)).TotalMilliseconds)
                    try {
                        if ($p.PingTask.Wait($remMs) -and $p.PingTask.Result) {
                            $pingOk = ($p.PingTask.Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
                            if ($pingOk -and $p.PingTask.Result.Address -and $p.PingTask.Result.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                                $candIp = $p.PingTask.Result.Address.IPAddressToString
                                if ($candIp -and $candIp -ne '0.0.0.0') {
                                    $resolvedIp = $candIp
                                }
                            }
                        }
                    } catch {}
                }

                $tcpOk = $false
                if ($p.TcpIar) {
                    $remMs = [math]::Max(1, [int]($deadline - (Get-Date)).TotalMilliseconds)
                    try {
                        if ($p.TcpIar.AsyncWaitHandle.WaitOne($remMs, $false)) {
                            $p.Client.EndConnect($p.TcpIar)
                            $tcpOk = $true
                        }
                    } catch {}
                }

                if (-not $resolvedIp -and ($pingOk -or $tcpOk)) {
                    try {
                        $addrs = @([System.Net.Dns]::GetHostAddresses($p.Name) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
                        if ($addrs.Count -gt 0) { $resolvedIp = $addrs[0].IPAddressToString }
                    } catch {}
                }

                $ptrHost = $null
                $staleDns = $false
                if ($resolvedIp -and ($pingOk -or $tcpOk)) {
                    if (-not $ptrCache.ContainsKey($resolvedIp)) {
                        $ptrFound = $null
                        try {
                            $ptrRec = Resolve-DnsName -Name $resolvedIp -Type PTR -DnsOnly -ErrorAction SilentlyContinue | Select-Object -First 1
                            if ($ptrRec -and $ptrRec.NameHost) { $ptrFound = [string]$ptrRec.NameHost }
                        } catch {}
                        $ptrCache[$resolvedIp] = $ptrFound
                    }
                    $ptrHost = $ptrCache[$resolvedIp]
                    if ($ptrHost) {
                        $ptrShort = ($ptrHost -split '\.')[0]
                        if ($ptrShort -and ($ptrShort -ine $p.Name)) {
                            $staleDns = $true
                        }
                    }
                }

                $map[$p.Name.ToUpperInvariant()] = [pscustomobject]@{
                    PingOk     = $pingOk
                    TcpOk      = $tcpOk
                    ResolvedIp = $resolvedIp
                    PtrHost    = $ptrHost
                    StaleDns   = $staleDns
                }
            }
        } finally {
            foreach ($p in $probes) {
                try { if ($p.Ping) { $p.Ping.Dispose() } } catch {}
                try { if ($p.Client) { $p.Client.Close() } } catch {}
            }
        }
    }
    return $map
}

function ConvertTo-SqlLiteral {
    param([string]$Value)
    if ($null -eq $Value -or $Value -eq '') { return 'NULL' }
    return "'" + ($Value -replace "'", "''") + "'"
}

function ConvertTo-SqlNumber {
    param($Value)
    if ($null -eq $Value) { return 'NULL' }
    return [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $Value)
}

function ConvertTo-SqlJsonb {
    param($Object)
    if ($null -eq $Object) { return 'NULL' }
    $json = ConvertTo-Json -InputObject $Object -Depth 5 -Compress
    return (ConvertTo-SqlLiteral $json) + '::jsonb'
}

function Get-MonitorDbPassword {
    param([pscustomobject]$DbConfig)

    if ($DbConfig.PasswordEnvVar) {
        $envPass = [Environment]::GetEnvironmentVariable($DbConfig.PasswordEnvVar)
        if ($envPass) { return $envPass }
    }

    $passFile = $null
    if ($DbConfig.PSObject.Properties['PasswordFile'] -and $DbConfig.PasswordFile) {
        $passFile = $DbConfig.PasswordFile
    } else {
        $defaultSecret = Join-Path (Split-Path $PSScriptRoot -Parent) 'secrets\pgpass_itmonitor.xml'
        if (Test-Path $defaultSecret) { $passFile = $defaultSecret }
    }

    if ($passFile -and (Test-Path $passFile)) {
        $secretObj = Import-Clixml -Path $passFile
        $secStr = if ($secretObj -is [System.Management.Automation.PSCredential]) {
            $secretObj.Password
        } elseif ($secretObj -is [System.Security.SecureString]) {
            $secretObj
        } else {
            throw "Unsupported DPAPI credential object in '$passFile'."
        }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secStr)
        try {
            return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }

    throw "Database credential not available: neither '$($DbConfig.PasswordEnvVar)' nor DPAPI credential file '$passFile' is configured."
}

function Invoke-MonitorSql {
    param(
        [pscustomobject]$DbConfig,
        [string]$Sql,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return $null }
    if (-not (Test-Path $DbConfig.PsqlPath)) {
        throw "psql.exe not found at $($DbConfig.PsqlPath)"
    }

    $connectTimeout = if ($DbConfig.PSObject.Properties['ConnectTimeoutSeconds'] -and $DbConfig.ConnectTimeoutSeconds) { [int]$DbConfig.ConnectTimeoutSeconds } else { 5 }
    $stmtTimeoutMs  = if ($DbConfig.PSObject.Properties['StatementTimeoutMs'] -and $DbConfig.StatementTimeoutMs) { [int]$DbConfig.StatementTimeoutMs } else { 15000 }
    $maxRetries     = if ($DbConfig.PSObject.Properties['MaxRetries'] -and $null -ne $DbConfig.MaxRetries) { [int]$DbConfig.MaxRetries } else { 2 }

    $pgPass = Get-MonitorDbPassword -DbConfig $DbConfig
    $wrappedSql = "SET statement_timeout = $stmtTimeoutMs;`n$Sql"

    $env:PGPASSWORD = $pgPass
    $env:PGCONNECT_TIMEOUT = "$connectTimeout"
    try {
        for ($attempt = 0; $attempt -le $maxRetries; $attempt++) {
            $result = $wrappedSql | & $DbConfig.PsqlPath `
                -h $DbConfig.Host `
                -p $DbConfig.Port `
                -U $DbConfig.Username `
                -d $DbConfig.DatabaseName `
                -v ON_ERROR_STOP=1 `
                -w -q -t -A 2>&1

            if ($LASTEXITCODE -eq 0) {
                [string[]]$outLines = @($result | ForEach-Object { "$_" } | Where-Object { $_.Trim() -ne '' })
                return ,$outLines
            }

            $errText = ($result | Out-String).Trim()
            $isTransient = ($errText -match 'could not connect|timeout expired|connection to server|terminating connection|server closed the connection|connection reset|deadlock detected|could not translate host name')
            if (-not $isTransient -or $attempt -ge $maxRetries) {
                throw "psql failed ($LASTEXITCODE): $errText"
            }

            $backoffSec = [int][math]::Pow(2, $attempt)
            Start-Sleep -Seconds $backoffSec
        }
    } finally {
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
        Remove-Item Env:\PGCONNECT_TIMEOUT -ErrorAction SilentlyContinue
        $pgPass = $null
    }
}

function Start-MonitorRun {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return 0L }
    $sql = @"
INSERT INTO monitor_runs (started_at, status, host_name)
VALUES (NOW(), 'running', $(ConvertTo-SqlLiteral $env:COMPUTERNAME))
RETURNING id;
"@
    $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($rows.Count -gt 0) {
        return [long]$rows[0]
    }
    return 0L
}

function Complete-MonitorRun {
    param(
        [long]$RunId,
        [string]$Status,
        [int]$DevicesChecked,
        [int]$IncidentsOpened,
        [int]$DurationMs,
        [string]$ErrorMessage,
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive -or $RunId -le 0) { return }
    $trimmedErr = if ($ErrorMessage) {
        if ($ErrorMessage.Length -gt 2000) { $ErrorMessage.Substring(0, 2000) } else { $ErrorMessage }
    } else { $null }

    $sql = @"
UPDATE monitor_runs
SET finished_at = NOW(),
    status = $(ConvertTo-SqlLiteral $Status),
    devices_checked = $DevicesChecked,
    incidents_opened = $IncidentsOpened,
    duration_ms = $DurationMs,
    error_message = $(ConvertTo-SqlLiteral $trimmedErr)
WHERE id = $RunId;
"@
    Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | Out-Null
}

function Get-N8nWebhookSecret {
    param([pscustomobject]$N8nConfig)
    if (-not $N8nConfig) { return $null }
    if ($N8nConfig.PSObject.Properties['WebhookSecretEnvVar'] -and $N8nConfig.WebhookSecretEnvVar) {
        $envSecret = [Environment]::GetEnvironmentVariable($N8nConfig.WebhookSecretEnvVar)
        if ($envSecret) { return $envSecret.Trim() }
    }
    $secFile = $null
    if ($N8nConfig.PSObject.Properties['WebhookSecretFile'] -and $N8nConfig.WebhookSecretFile) {
        $secFile = $N8nConfig.WebhookSecretFile
    } else {
        $defaultSec = Join-Path (Split-Path $PSScriptRoot -Parent) 'secrets\n8n_webhook_secret.xml'
        if (Test-Path $defaultSec) { $secFile = $defaultSec }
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
        $secStr = if ($secretObj -is [System.Management.Automation.PSCredential]) {
            $secretObj.Password
        } elseif ($secretObj -is [System.Security.SecureString]) {
            $secretObj
        } else {
            throw "Unsupported DPAPI secret object in '$secFile'."
        }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secStr)
        try {
            return ([System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)).Trim()
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    return $null
}

function Send-N8nEvent {
    param(
        [pscustomobject]$N8nConfig,
        [hashtable]$Payload,
        [bool]$IsDryRun,
        [string]$LogFile,
        [string]$WebhookUrlOverride = $null,
        [string]$WebhookSecretOverride = $null
    )
    $json = $Payload | ConvertTo-Json -Depth 6 -Compress
    if ($IsDryRun -or -not $N8nConfig -or -not $N8nConfig.Enabled) {
        Write-MonitorLog -Level INFO -LogFile $LogFile -Message "[DryRun/N8nDisabled] Notification payload queued/staged (event=$($Payload['event_kind']), category=$($Payload['category']), target=$($Payload['computer_name']))"
        return $true
    }
    $targetUrl = if ($WebhookUrlOverride) {
        $WebhookUrlOverride
    } elseif ($Payload['event_kind'] -eq 'recovery_alert' -and $N8nConfig.PSObject.Properties['RecoveryWebhookUrl'] -and $N8nConfig.RecoveryWebhookUrl) {
        $N8nConfig.RecoveryWebhookUrl
    } elseif ($N8nConfig.PSObject.Properties['CriticalWebhookUrl'] -and $N8nConfig.CriticalWebhookUrl) {
        $N8nConfig.CriticalWebhookUrl
    } else {
        $N8nConfig.WebhookUrl
    }
    if (-not $targetUrl -or $targetUrl -match 'YOUR_N8N_HOST') {
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message 'n8n WebhookUrl is not configured; event retained in durable outbox.'
        return $false
    }
    $secret = if ($WebhookSecretOverride) { $WebhookSecretOverride } else { Get-N8nWebhookSecret -N8nConfig $N8nConfig }
    if (-not $secret) {
        Write-MonitorLog -Level ERROR -LogFile $LogFile -Message 'n8n webhook secret is not configured; refusing unauthenticated webhook transmission.'
        return $false
    }
    $timeout = if ($N8nConfig.PSObject.Properties['TimeoutSeconds'] -and $N8nConfig.TimeoutSeconds) { [int]$N8nConfig.TimeoutSeconds } else { 10 }
    try {
        $headers = @{ 'X-Monitor-Webhook-Secret' = $secret }
        Invoke-RestMethod -Uri $targetUrl -Method Post -Headers $headers -ContentType 'application/json' -Body $json -TimeoutSec $timeout | Out-Null
        return $true
    } catch {
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Failed to deliver n8n webhook trigger (retained in outbox for retry): $($_.Exception.Message)"
        return $false
    } finally {
        $secret = $null
    }
}

function Save-DeviceMetrics {
    param(
        [long]$DeviceId,
        [string]$LastStatus,
        [bool]$PingOk,
        [bool]$WinRmOk,
        $CpuPct = $null,
        $RamUsedPct = $null,
        $DiskUsedPct = $null,
        [string]$SpoolerStatus = $null,
        $PrintJobCount = $null,
        $ServiceIssues = $null,
        [string]$RawError = $null,
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive,
        [string]$VerifiedIpAddress = $null
    )
    if (-not $IsDbActive -or $DeviceId -le 0) { return }

    $pingSql   = if ($PingOk) { 'TRUE' } else { 'FALSE' }
    $winrmSql  = if ($WinRmOk) { 'TRUE' } else { 'FALSE' }
    $issuesSql = if ($ServiceIssues -and @($ServiceIssues).Count -gt 0) { ConvertTo-SqlJsonb @($ServiceIssues) } else { 'NULL' }
    $ipUpdateClause = ''
    $parsedIp = $null
    if ($VerifiedIpAddress -and $VerifiedIpAddress -ne '0.0.0.0' -and [ipaddress]::TryParse($VerifiedIpAddress, [ref]$parsedIp) -and $parsedIp.IPAddressToString -ne '0.0.0.0') {
        $ipUpdateClause = ",`n    ip_address = $(ConvertTo-SqlLiteral $parsedIp.IPAddressToString)::inet"
    }

    $sql = @"
INSERT INTO device_metrics (
    device_id, ping_ok, winrm_ok, cpu_pct, ram_used_pct, c_disk_used_pct,
    spooler_status, spooler_job_count, service_issues, raw_error
) VALUES (
    $DeviceId, $pingSql, $winrmSql,
    $(ConvertTo-SqlNumber $CpuPct),
    $(ConvertTo-SqlNumber $RamUsedPct),
    $(ConvertTo-SqlNumber $DiskUsedPct),
    $(ConvertTo-SqlLiteral $SpoolerStatus),
    $(ConvertTo-SqlNumber $PrintJobCount),
    $issuesSql,
    $(ConvertTo-SqlLiteral $RawError)
);
UPDATE monitored_devices
SET last_status = $(ConvertTo-SqlLiteral $LastStatus),
    last_seen_at = CASE WHEN ($pingSql OR $winrmSql) THEN NOW() ELSE last_seen_at END$ipUpdateClause,
    updated_at = NOW()
WHERE id = $DeviceId
RETURNING id;
"@
    $devRows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($devRows.Count -eq 0) {
        throw "Save-DeviceMetrics affected 0 monitored_devices rows for device_id=$DeviceId"
    }
    return [int]$devRows.Count
}

function Open-OrUpdateIncident {
    param(
        [long]$DeviceId,
        [string]$ComputerName,
        [string]$Department,
        [string]$IncidentType,
        [ValidateSet('info', 'warning', 'critical')]
        [string]$Severity,
        [string]$Summary,
        [hashtable]$Details,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [string]$LogFile,
        [hashtable]$OutMeta = $null
    )
    $incidentId = 0L
    $occCount   = 1
    $firstDet   = ([datetime]::UtcNow).ToString('o')
    $isNew      = $true

    if ($IsDbActive -and $DeviceId -gt 0) {
        $sql = @"
INSERT INTO monitoring_incidents (
    device_id, incident_type, severity, status, summary, details,
    first_detected_at, last_detected_at, last_notified_at, occurrence_count
) VALUES (
    $DeviceId,
    $(ConvertTo-SqlLiteral $IncidentType),
    $(ConvertTo-SqlLiteral $Severity),
    'open',
    $(ConvertTo-SqlLiteral $Summary),
    $(ConvertTo-SqlJsonb $Details),
    NOW(), NOW(), NULL, 1
)
ON CONFLICT (device_id, incident_type) WHERE status = 'open'
DO UPDATE SET
    severity = EXCLUDED.severity,
    summary = EXCLUDED.summary,
    details = EXCLUDED.details,
    last_detected_at = NOW(),
    occurrence_count = monitoring_incidents.occurrence_count + 1
RETURNING id || '|' || (occurrence_count = 1) || '|' || occurrence_count || '|' || to_char(first_detected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
"@
        $rows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count -gt 0) {
            $parts      = "$($rows[0])" -split '\|', 4
            $incidentId = [long]$parts[0]
            $isNew      = ($parts[1] -in @('t', 'true'))
            if ($parts.Count -ge 3 -and $parts[2]) { $occCount = [int]$parts[2] }
            if ($parts.Count -ge 4 -and $parts[3]) { $firstDet = $parts[3] }
            if ($isNew) { $script:IncidentsOpened++ }
        }
    }

    if ($null -ne $OutMeta) {
        $OutMeta['IncidentId']      = $incidentId
        $OutMeta['IsNew']           = $isNew
        $OutMeta['OccurrenceCount'] = $occCount
        $OutMeta['FirstDetectedAt'] = $firstDet
    }

    return $incidentId
}

function Resolve-Incident {
    param(
        [long]$DeviceId,
        [string]$ComputerName,
        [string]$Department,
        [string]$IncidentType,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [string]$LogFile,
        [hashtable]$OutMeta = $null
    )
    if (-not $IsDbActive -or $DeviceId -le 0) { return 0 }

    $sql = @"
UPDATE monitoring_incidents
SET status = 'resolved', resolved_at = NOW()
WHERE device_id = $DeviceId
  AND incident_type = $(ConvertTo-SqlLiteral $IncidentType)
  AND status = 'open'
RETURNING id || '|' || to_char(first_detected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') || '|' || to_char(resolved_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
"@
    $rows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($rows.Count -gt 0) {
        $parts = "$($rows[0])" -split '\|', 3
        Write-MonitorLog -Level INFO -LogFile $LogFile -Message "Resolved incident '$IncidentType' on $ComputerName (id=$($parts[0]))"
        if ($null -ne $OutMeta) {
            $OutMeta['IncidentId']      = [long]$parts[0]
            $OutMeta['FirstDetectedAt'] = if ($parts.Count -ge 2) { $parts[1] } else { $null }
            $OutMeta['ResolvedAt']      = if ($parts.Count -ge 3) { $parts[2] } else { $null }
        }
    }
    return [int]$rows.Count
}

function Test-NotificationOutboxSchema {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return $false }
    try {
        $sql = @"
SELECT COUNT(*)
FROM information_schema.tables
WHERE table_schema = 'public'
  AND table_name IN ('notification_states', 'notification_outbox', 'notification_health_events', 'sustained_metric_windows');
"@
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        return ($rows.Count -gt 0 -and [int]$rows[0] -ge 4)
    } catch {
        return $false
    }
}

function Get-N8nNotificationSettings {
    param([pscustomobject]$Config)
    $n8n = if ($Config -and $Config.PSObject.Properties['N8n']) { $Config.N8n } else { $null }
    $thr = if ($Config -and $Config.PSObject.Properties['Thresholds']) { $Config.Thresholds } else { $null }
    $sec = if ($Config -and $Config.PSObject.Properties['SecurityMonitoring']) { $Config.SecurityMonitoring } else { $null }
    $catObj = if ($n8n -and $n8n.PSObject.Properties['Categories']) { $n8n.Categories } else { $null }

    $catFlag = {
        param([string]$Name)
        if ($null -eq $catObj -or -not $catObj.PSObject.Properties[$Name]) { return $true }
        return [bool]$catObj.$Name
    }

    return [pscustomobject]@{
        Enabled                    = if ($n8n -and $n8n.PSObject.Properties['Enabled']) { [bool]$n8n.Enabled } else { $false }
        Mode                       = if ($n8n -and $n8n.PSObject.Properties['Mode'] -and $n8n.Mode) { "$($n8n.Mode)".ToLowerInvariant() } else { 'test' }
        PortalUrl                  = if ($n8n -and $n8n.PSObject.Properties['PortalUrl'] -and $n8n.PortalUrl) { "$($n8n.PortalUrl)" } else { 'http://10.0.0.10:8080/' }
        CompanionAppHealthUrl      = if ($n8n -and $n8n.PSObject.Properties['CompanionAppHealthUrl'] -and $n8n.CompanionAppHealthUrl) { "$($n8n.CompanionAppHealthUrl)" } else { '' }
        DeduplicationEnabled       = if ($n8n -and $n8n.PSObject.Properties['DeduplicationEnabled']) { [bool]$n8n.DeduplicationEnabled } else { $true }
        MaxRetries                 = if ($n8n -and $n8n.PSObject.Properties['MaxRetries'] -and $n8n.MaxRetries) { [int]$n8n.MaxRetries } else { 5 }
        ConfirmOfflineCycles       = if ($n8n -and $n8n.PSObject.Properties['ConfirmOfflineCycles'] -and $n8n.ConfirmOfflineCycles) { [int]$n8n.ConfirmOfflineCycles } else { 2 }
        ConfirmDbFailureCycles     = if ($n8n -and $n8n.PSObject.Properties['ConfirmDbFailureCycles'] -and $n8n.ConfirmDbFailureCycles) { [int]$n8n.ConfirmDbFailureCycles } else { 2 }
        ConfirmServiceStoppedCycles= if ($n8n -and $n8n.PSObject.Properties['ConfirmServiceStoppedCycles'] -and $n8n.ConfirmServiceStoppedCycles) { [int]$n8n.ConfirmServiceStoppedCycles } else { 2 }
        ServerCpuCritPercent       = if ($thr -and $thr.PSObject.Properties['ServerCpuCritPercent'] -and $thr.ServerCpuCritPercent) { [double]$thr.ServerCpuCritPercent } else { 90.0 }
        ServerRamCritPercent       = if ($thr -and $thr.PSObject.Properties['ServerRamCritPercent'] -and $thr.ServerRamCritPercent) { [double]$thr.ServerRamCritPercent } else { 90.0 }
        ServerPerfSustainedMinutes = if ($thr -and $thr.PSObject.Properties['ServerPerfSustainedMinutes'] -and $null -ne $thr.ServerPerfSustainedMinutes) { [int]$thr.ServerPerfSustainedMinutes } else { 30 }
        ServerPerfRecoveryPercent  = if ($thr -and $thr.PSObject.Properties['ServerPerfRecoveryPercent'] -and $thr.ServerPerfRecoveryPercent) { [double]$thr.ServerPerfRecoveryPercent } else { 85.0 }
        ServerPerfRecoveryMinutes  = if ($thr -and $thr.PSObject.Properties['ServerPerfRecoveryMinutes'] -and $null -ne $thr.ServerPerfRecoveryMinutes) { [int]$thr.ServerPerfRecoveryMinutes } else { 10 }
        ServerDiskSustainedCritPct = if ($thr -and $thr.PSObject.Properties['ServerDiskSustainedCritPercent'] -and $thr.ServerDiskSustainedCritPercent) { [double]$thr.ServerDiskSustainedCritPercent } else { 95.0 }
        SustainedMaxGapMinutes     = if ($thr -and $thr.PSObject.Properties['SustainedMaxGapMinutes'] -and $thr.SustainedMaxGapMinutes) { [int]$thr.SustainedMaxGapMinutes } else { 12 }
        MinConsecutiveSamples      = if ($thr -and $thr.PSObject.Properties['MinConsecutiveSamples'] -and $thr.MinConsecutiveSamples) { [int]$thr.MinConsecutiveSamples } else { 2 }
        CriticalLockoutBurstCount  = if ($sec -and $sec.PSObject.Properties['CriticalLockoutBurstCount'] -and $sec.CriticalLockoutBurstCount) { [int]$sec.CriticalLockoutBurstCount } else { 3 }
        Categories                 = @{
            server_unavailable        = (& $catFlag 'ServerUnavailable')
            dc_unavailable            = (& $catFlag 'DcUnavailable')
            monitoring_db_unavailable = (& $catFlag 'MonitoringDbUnavailable')
            companion_app_db_unavailable    = (& $catFlag 'CompanionAppDbUnavailable')
            monitoring_engine_down    = (& $catFlag 'MonitoringEngineDown')
            security_incident         = (& $catFlag 'SecurityIncident')
            remediation_failed        = (& $catFlag 'RemediationFailed')
            server_cpu_sustained      = (& $catFlag 'ServerPerformance')
            server_ram_sustained      = (& $catFlag 'ServerPerformance')
            server_service_stopped    = (& $catFlag 'ServerServiceStopped')
            server_disk_sustained     = (& $catFlag 'ServerDiskSustained')
            server_predictive_critical= (& $catFlag 'ServerPerformance')
        }
    }
}

function Test-CriticalNotificationEligibility {
    param(
        [string]$ComputerName,
        [string]$DeviceType,
        [string]$IncidentType,
        [string]$Severity,
        [string]$Category,
        [pscustomobject]$NotificationSettings,
        [string]$RemediationStatus = $null
    )
    $devTypeNorm = if ($DeviceType) { $DeviceType.Trim().ToLowerInvariant() } else { '' }
    $catNorm     = if ($Category) { $Category.Trim().ToLowerInvariant() } else { '' }
    $sevNorm     = if ($Severity) { $Severity.Trim().ToLowerInvariant() } else { '' }

    if (-not $ComputerName -or -not $catNorm) {
        return [pscustomobject]@{ Eligible = $false; Reason = 'missing_required_fields' }
    }
    if ($devTypeNorm -in @('workstation', 'laptop') -and $catNorm -ne 'remediation_failed') {
        return [pscustomobject]@{ Eligible = $false; Reason = 'excluded_workstation_device' }
    }
    if ($catNorm -eq 'remediation_failed' -and $RemediationStatus -and $RemediationStatus -notin @('failed', 'verification_failed')) {
        return [pscustomobject]@{ Eligible = $false; Reason = 'excluded_non_failed_remediation' }
    }
    if (-not $NotificationSettings.Categories.ContainsKey($catNorm)) {
        return [pscustomobject]@{ Eligible = $false; Reason = 'ineligible_category' }
    }
    if (-not [bool]$NotificationSettings.Categories[$catNorm]) {
        return [pscustomobject]@{ Eligible = $false; Reason = 'category_disabled' }
    }
    if ($sevNorm -ne 'critical') {
        return [pscustomobject]@{ Eligible = $false; Reason = 'non_critical_severity' }
    }
    return [pscustomobject]@{ Eligible = $true; Category = $catNorm; Reason = 'eligible' }
}

function Update-SustainedServerMetricWindow {
    param(
        [long]$DeviceId,
        [string]$ComputerName,
        [string]$DeviceType,
        [ValidateSet('cpu_pct', 'ram_used_pct', 'c_disk_used_pct')]
        [string]$MetricName,
        $MetricValue,
        [datetime]$ObservedAtUtc,
        [double]$HighThreshold,
        [int]$SustainedMinutes,
        [double]$RecoveryThreshold,
        [int]$RecoveryMinutes,
        [int]$MaxGapMinutes = 12,
        [int]$MinConsecutiveSamples = 2,
        [hashtable]$MemoryStore = $null,
        [pscustomobject]$DbConfig = $null,
        [bool]$IsDbActive = $false
    )
    $devNorm = if ($DeviceType) { $DeviceType.Trim().ToLowerInvariant() } else { '' }
    if ($devNorm -notin @('server', 'dc')) {
        return [pscustomobject]@{ Action = 'excluded_non_server'; State = 'normal'; ShouldAlert = $false; ShouldRecover = $false }
    }

    $obsUtc = $ObservedAtUtc.ToUniversalTime()
    $storeKey = "$DeviceId`:$MetricName"
    $cur = $null

    if ($null -ne $MemoryStore) {
        if ($MemoryStore.ContainsKey($storeKey)) { $cur = $MemoryStore[$storeKey] }
    } elseif ($IsDbActive -and $DeviceId -gt 0) {
        $sql = @"
SELECT state,
       COALESCE(to_char(breach_started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), ''),
       COALESCE(to_char(last_breach_sample_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), ''),
       breach_sample_count,
       COALESCE(to_char(recovery_started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), ''),
       COALESCE(to_char(last_recovery_sample_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), ''),
       recovery_sample_count,
       COALESCE(peak_value::text, '')
FROM sustained_metric_windows
WHERE device_id = $DeviceId AND metric_name = $(ConvertTo-SqlLiteral $MetricName);
"@
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count -gt 0) {
            $p = "$($rows[0])" -split '\|', 8
            $parseDt = {
                param([string]$s)
                if (-not $s) { return $null }
                return [datetime]::Parse($s, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal)
            }
            $cur = @{
                State                = $p[0]
                BreachStartedAtUtc   = (& $parseDt $p[1])
                LastBreachSampleUtc  = (& $parseDt $p[2])
                BreachSampleCount    = [int]$p[3]
                RecoveryStartedAtUtc = (& $parseDt $p[4])
                LastRecoverySampleUtc= (& $parseDt $p[5])
                RecoverySampleCount  = [int]$p[6]
                PeakValue            = if ($p.Count -ge 8 -and $p[7]) { [double]$p[7] } else { $null }
            }
        }
    }

    $curState       = if ($cur) { $cur.State } else { 'normal' }
    $breachStart    = if ($cur) { $cur.BreachStartedAtUtc } else { $null }
    $lastBreachAt   = if ($cur) { $cur.LastBreachSampleUtc } else { $null }
    $breachCount    = if ($cur) { [int]$cur.BreachSampleCount } else { 0 }
    $recStart       = if ($cur) { $cur.RecoveryStartedAtUtc } else { $null }
    $lastRecAt      = if ($cur) { $cur.LastRecoverySampleUtc } else { $null }
    $recCount       = if ($cur) { [int]$cur.RecoverySampleCount } else { 0 }
    $peakVal        = if ($cur) { $cur.PeakValue } else { $null }

    # Missing monitoring cycle or offline device: NEVER count as an observation and NEVER treat as recovery
    if ($null -eq $MetricValue) {
        return [pscustomobject]@{
            Action        = 'missing_metric'
            State         = $curState
            ShouldAlert   = $false
            ShouldRecover = $false
        }
    }

    $val = [double]$MetricValue
    $action = 'normal'
    $shouldAlert = $false
    $shouldRecover = $false
    $elapsedMin = 0.0
    $recElapsedMin = 0.0
    $origPeak = $peakVal
    $origBreachStart = $breachStart

    if ($val -ge $HighThreshold) {
        $recStart = $null
        $lastRecAt = $null
        $recCount = 0

        if ($curState -in @('active', 'recovering')) {
            $curState = 'active'
            $peakVal = if ($null -eq $peakVal) { $val } else { [math]::Max([double]$peakVal, $val) }
            $action = 'still_active'
        } else {
            $gapOk = ($curState -eq 'breaching' -and $null -ne $lastBreachAt -and (($obsUtc - $lastBreachAt).TotalMinutes -ge 0) -and (($obsUtc - $lastBreachAt).TotalMinutes -le $MaxGapMinutes))
            if ($gapOk) {
                $breachCount++
                $peakVal = if ($null -eq $peakVal) { $val } else { [math]::Max([double]$peakVal, $val) }
            } else {
                $breachStart = $obsUtc
                $breachCount = 1
                $peakVal = $val
            }
            $lastBreachAt = $obsUtc
            $elapsedMin = ($obsUtc - $breachStart).TotalMinutes
            if ($elapsedMin -ge $SustainedMinutes -and $breachCount -ge $MinConsecutiveSamples) {
                $curState = 'active'
                $shouldAlert = $true
                $action = 'trigger_critical'
            } else {
                $curState = 'breaching'
                $action = 'breaching'
            }
        }
    } elseif ($val -lt $RecoveryThreshold) {
        if ($curState -in @('active', 'recovering')) {
            $gapOk = ($curState -eq 'recovering' -and $null -ne $lastRecAt -and (($obsUtc - $lastRecAt).TotalMinutes -ge 0) -and (($obsUtc - $lastRecAt).TotalMinutes -le $MaxGapMinutes))
            if ($gapOk) {
                $recCount++
            } else {
                $recStart = $obsUtc
                $recCount = 1
            }
            $lastRecAt = $obsUtc
            $recElapsedMin = ($obsUtc - $recStart).TotalMinutes
            if ($recElapsedMin -ge $RecoveryMinutes -and $recCount -ge $MinConsecutiveSamples) {
                $origPeak = $peakVal
                $origBreachStart = $breachStart
                $curState = 'normal'
                $breachStart = $null
                $lastBreachAt = $null
                $breachCount = 0
                $recStart = $null
                $lastRecAt = $null
                $recCount = 0
                $peakVal = $null
                $shouldRecover = $true
                $action = 'trigger_recovery'
            } else {
                $curState = 'recovering'
                $action = 'recovering'
            }
        } else {
            $curState = 'normal'
            $breachStart = $null
            $lastBreachAt = $null
            $breachCount = 0
            $recStart = $null
            $lastRecAt = $null
            $recCount = 0
            $peakVal = $null
            $action = 'normal'
        }
    } else {
        # Hysteresis band: e.g., 85% <= value < 90%
        if ($curState -in @('active', 'recovering')) {
            $curState = 'active'
            $recStart = $null
            $lastRecAt = $null
            $recCount = 0
            $action = 'hysteresis_hold'
        } else {
            $curState = 'normal'
            $breachStart = $null
            $lastBreachAt = $null
            $breachCount = 0
            $recStart = $null
            $lastRecAt = $null
            $recCount = 0
            $peakVal = $null
            $action = 'normal'
        }
    }

    $nextRecord = @{
        State                 = $curState
        BreachStartedAtUtc    = $breachStart
        LastBreachSampleUtc   = $lastBreachAt
        BreachSampleCount     = $breachCount
        RecoveryStartedAtUtc  = $recStart
        LastRecoverySampleUtc = $lastRecAt
        RecoverySampleCount   = $recCount
        PeakValue             = $peakVal
    }
    if ($null -ne $MemoryStore) {
        $MemoryStore[$storeKey] = $nextRecord
    } elseif ($IsDbActive -and $DeviceId -gt 0) {
        $fmtTs = {
            param($dt)
            if ($null -eq $dt) { return 'NULL' }
            return (ConvertTo-SqlLiteral $dt.ToUniversalTime().ToString('o')) + '::timestamptz'
        }
        $upsertSql = @"
INSERT INTO sustained_metric_windows (
    device_id, metric_name, state,
    breach_started_at, last_breach_sample_at, breach_sample_count,
    recovery_started_at, last_recovery_sample_at, recovery_sample_count,
    last_observed_at, last_value, peak_value, updated_at
) VALUES (
    $DeviceId, $(ConvertTo-SqlLiteral $MetricName), $(ConvertTo-SqlLiteral $curState),
    $(& $fmtTs $breachStart), $(& $fmtTs $lastBreachAt), $breachCount,
    $(& $fmtTs $recStart), $(& $fmtTs $lastRecAt), $recCount,
    $(& $fmtTs $obsUtc), $(ConvertTo-SqlNumber $val), $(ConvertTo-SqlNumber $peakVal), NOW()
)
ON CONFLICT (device_id, metric_name)
DO UPDATE SET
    state = EXCLUDED.state,
    breach_started_at = EXCLUDED.breach_started_at,
    last_breach_sample_at = EXCLUDED.last_breach_sample_at,
    breach_sample_count = EXCLUDED.breach_sample_count,
    recovery_started_at = EXCLUDED.recovery_started_at,
    last_recovery_sample_at = EXCLUDED.last_recovery_sample_at,
    recovery_sample_count = EXCLUDED.recovery_sample_count,
    last_observed_at = EXCLUDED.last_observed_at,
    last_value = EXCLUDED.last_value,
    peak_value = EXCLUDED.peak_value,
    updated_at = NOW();
"@
        Invoke-MonitorSql -DbConfig $DbConfig -Sql $upsertSql -IsDbActive $IsDbActive | Out-Null
    }

    return [pscustomobject]@{
        Action                    = $action
        State                     = $curState
        ShouldAlert               = $shouldAlert
        ShouldRecover             = $shouldRecover
        CurrentValue              = $val
        PeakValue                 = $origPeak
        Threshold                 = $HighThreshold
        RecoveryThreshold         = $RecoveryThreshold
        ElapsedMinutes            = [math]::Round($elapsedMin, 1)
        RecoveryElapsedMinutes    = [math]::Round($recElapsedMin, 1)
        SampleCount               = $breachCount
        BreachStartedAtUtc        = $origBreachStart
        RecoveredAtUtc            = if ($shouldRecover) { $obsUtc } else { $null }
    }
}

function Enqueue-CriticalNotification {
    param(
        [long]$DeviceId = 0L,
        [long]$IncidentId = 0L,
        [string]$ComputerName,
        [string]$IpAddress = $null,
        [string]$DeviceType,
        [string]$IncidentType,
        [string]$Category,
        [string]$Severity = 'critical',
        [string]$IncidentTitle,
        [string]$Description,
        [string]$RequiredAction = 'IT investigation is required.',
        [string]$MetricName = $null,
        $CurrentValue = $null,
        $ThresholdValue = $null,
        $DurationMinutes = $null,
        [string]$DetectedAtIso = $null,
        [string]$RemediationStatus = $null,
        [string]$FingerprintOverride = $null,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [string]$LogFile,
        [hashtable]$MemoryNotifyStore = $null
    )
    $settings = Get-N8nNotificationSettings -Config $Config
    $elig = Test-CriticalNotificationEligibility -ComputerName $ComputerName -DeviceType $DeviceType `
        -IncidentType $IncidentType -Severity $Severity -Category $Category `
        -NotificationSettings $settings -RemediationStatus $RemediationStatus
    if (-not $elig.Eligible) {
        return [pscustomobject]@{ Enqueued = $false; Deduplicated = $false; Reason = $elig.Reason; OutboxId = 0L }
    }

    $fingerprint = if ($FingerprintOverride) {
        $FingerprintOverride
    } elseif ($DeviceId -gt 0) {
        "device:${DeviceId}:incident:${IncidentType}"
    } else {
        "host:$($ComputerName.ToUpperInvariant()):incident:${IncidentType}"
    }
    $detIso = if ($DetectedAtIso) { $DetectedAtIso } else { ([datetime]::UtcNow).ToString('o') }
    $subject = "[CRITICAL] $ComputerName - $IncidentTitle"
    if ($settings.Mode -eq 'test') { $subject = "[TEST] $subject" }

    $payload = @{
        event_kind            = 'critical_alert'
        incident_fingerprint  = $fingerprint
        category              = $elig.Category
        severity              = 'critical'
        mode                  = $settings.Mode
        incident_title        = $IncidentTitle
        computer_name         = $ComputerName
        ip_address            = $IpAddress
        device_type           = $DeviceType
        incident_type         = $IncidentType
        incident_id           = if ($IncidentId -gt 0) { $IncidentId } else { $null }
        metric_name           = $MetricName
        current_value         = $CurrentValue
        threshold_value       = $ThresholdValue
        duration_minutes      = $DurationMinutes
        detected_at           = $detIso
        status                = 'Active'
        description           = $Description
        required_action       = $RequiredAction
        portal_url            = $settings.PortalUrl
        subject               = $subject
    }

    if ($null -ne $MemoryNotifyStore) {
        if (-not $MemoryNotifyStore.ContainsKey('States')) { $MemoryNotifyStore['States'] = @{} }
        if (-not $MemoryNotifyStore.ContainsKey('Outbox')) { $MemoryNotifyStore['Outbox'] = New-Object System.Collections.ArrayList }
        if (-not $MemoryNotifyStore.ContainsKey('NextOutboxId')) { $MemoryNotifyStore['NextOutboxId'] = 1L }

        $states = $MemoryNotifyStore['States']
        $existing = if ($states.ContainsKey($fingerprint)) { $states[$fingerprint] } else { $null }
        if ($settings.DeduplicationEnabled -and $existing -and $existing.LifecycleState -in @('pending_alert', 'alert_sent', 'alert_failed')) {
            $existing.LastDetectedAt = $detIso
            return [pscustomobject]@{ Enqueued = $false; Deduplicated = $true; Reason = 'already_active'; OutboxId = 0L }
        }

        $cycleToken = [guid]::NewGuid().ToString('N').Substring(0, 12)
        $states[$fingerprint] = @{
            IncidentFingerprint = $fingerprint
            DeviceId            = $DeviceId
            IncidentId          = $IncidentId
            ComputerName        = $ComputerName
            DeviceType          = $DeviceType
            IncidentType        = $IncidentType
            Category            = $elig.Category
            LifecycleState      = 'pending_alert'
            IsAlertDelivered    = $false
            ActiveCycleToken    = $cycleToken
            FirstDetectedAt     = $detIso
            LastDetectedAt      = $detIso
            OriginalMetricValue = $CurrentValue
            ThresholdValue      = $ThresholdValue
            SustainedMinutes    = $DurationMinutes
        }
        $outboxId = [long]$MemoryNotifyStore['NextOutboxId']
        $MemoryNotifyStore['NextOutboxId'] = $outboxId + 1L
        $payload['outbox_id'] = $outboxId
        $payload['dedup_key'] = "alert:${fingerprint}:${cycleToken}"
        $null = $MemoryNotifyStore['Outbox'].Add([pscustomobject]@{
            Id                  = $outboxId
            EventKind           = 'critical_alert'
            IncidentFingerprint = $fingerprint
            DedupKey            = $payload['dedup_key']
            DeliveryStatus      = 'pending'
            Payload             = $payload
        })
        $pushed = Send-N8nEvent -N8nConfig $Config.N8n -Payload $payload -IsDryRun $IsDryRun -LogFile $LogFile
        return [pscustomobject]@{ Enqueued = $true; Deduplicated = $false; Reason = 'enqueued'; OutboxId = $outboxId; WebhookPushed = $pushed }
    }

    if (-not $IsDbActive) {
        return [pscustomobject]@{ Enqueued = $false; Deduplicated = $false; Reason = 'db_inactive'; OutboxId = 0L }
    }

    $cycleToken = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $devIdSql   = if ($DeviceId -gt 0) { "$DeviceId" } else { 'NULL' }
    $incIdSql   = if ($IncidentId -gt 0) { "$IncidentId" } else { 'NULL' }

    # Atomic state insert/re-open ONLY when no active cycle exists (dedup survives restarts and races)
    $stateSql = @"
INSERT INTO notification_states (
    incident_fingerprint, device_id, incident_id, computer_name, device_type,
    incident_type, category, severity, lifecycle_state, is_alert_delivered,
    active_cycle_token, first_detected_at, last_detected_at,
    original_metric_value, threshold_value, sustained_minutes, updated_at
) VALUES (
    $(ConvertTo-SqlLiteral $fingerprint), $devIdSql, $incIdSql,
    $(ConvertTo-SqlLiteral $ComputerName), $(ConvertTo-SqlLiteral $DeviceType),
    $(ConvertTo-SqlLiteral $IncidentType), $(ConvertTo-SqlLiteral $elig.Category), 'critical',
    'pending_alert', FALSE, $(ConvertTo-SqlLiteral $cycleToken),
    $(ConvertTo-SqlLiteral $detIso)::timestamptz, NOW(),
    $(ConvertTo-SqlNumber $CurrentValue), $(ConvertTo-SqlNumber $ThresholdValue), $(ConvertTo-SqlNumber $DurationMinutes), NOW()
)
ON CONFLICT (incident_fingerprint)
DO UPDATE SET
    incident_id = COALESCE(EXCLUDED.incident_id, notification_states.incident_id),
    last_detected_at = NOW(),
    lifecycle_state = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN 'pending_alert'
        ELSE notification_states.lifecycle_state
    END,
    is_alert_delivered = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN FALSE
        ELSE notification_states.is_alert_delivered
    END,
    active_cycle_token = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN EXCLUDED.active_cycle_token
        ELSE notification_states.active_cycle_token
    END,
    first_detected_at = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN EXCLUDED.first_detected_at
        ELSE notification_states.first_detected_at
    END,
    recovered_at = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN NULL
        ELSE notification_states.recovered_at
    END,
    recovery_sent_at = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN NULL
        ELSE notification_states.recovery_sent_at
    END,
    original_metric_value = CASE
        WHEN notification_states.lifecycle_state IN ('recovered', 'suppressed') THEN EXCLUDED.original_metric_value
        ELSE notification_states.original_metric_value
    END,
    updated_at = NOW()
RETURNING id || '|' || active_cycle_token || '|' || (active_cycle_token = $(ConvertTo-SqlLiteral $cycleToken));
"@
    $stRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $stateSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($stRows.Count -eq 0) {
        return [pscustomobject]@{ Enqueued = $false; Deduplicated = $false; Reason = 'state_upsert_empty'; OutboxId = 0L }
    }
    $stParts = "$($stRows[0])" -split '\|', 3
    $stateId = [long]$stParts[0]
    $activeToken = $stParts[1]
    $dedupKey = "alert:${fingerprint}:${activeToken}"

    $outSql = @"
INSERT INTO notification_outbox (
    notification_state_id, event_kind, incident_fingerprint, dedup_key,
    device_id, incident_id, computer_name, ip_address, device_type,
    incident_type, category, severity, subject, payload,
    delivery_status, max_attempts
) VALUES (
    $stateId, 'critical_alert', $(ConvertTo-SqlLiteral $fingerprint), $(ConvertTo-SqlLiteral $dedupKey),
    $devIdSql, $incIdSql, $(ConvertTo-SqlLiteral $ComputerName), $(ConvertTo-SqlLiteral $IpAddress),
    $(ConvertTo-SqlLiteral $DeviceType), $(ConvertTo-SqlLiteral $IncidentType), $(ConvertTo-SqlLiteral $elig.Category),
    'critical', $(ConvertTo-SqlLiteral $subject), $(ConvertTo-SqlJsonb $payload),
    'pending', $([int]$settings.MaxRetries)
)
ON CONFLICT (dedup_key) DO NOTHING
RETURNING id;
"@
    $outRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $outSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($outRows.Count -eq 0) {
        return [pscustomobject]@{ Enqueued = $false; Deduplicated = $true; Reason = 'already_enqueued'; OutboxId = 0L }
    }

    $outboxId = [long]$outRows[0]
    $payload['outbox_id'] = $outboxId
    $payload['dedup_key'] = $dedupKey
    $pushed = Send-N8nEvent -N8nConfig $Config.N8n -Payload $payload -IsDryRun $IsDryRun -LogFile $LogFile
    Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Enqueued critical notification outbox #$outboxId [$($elig.Category)] for $ComputerName (WebhookPushed=$pushed)"
    return [pscustomobject]@{ Enqueued = $true; Deduplicated = $false; Reason = 'enqueued'; OutboxId = $outboxId; WebhookPushed = $pushed }
}

function Enqueue-RecoveryNotification {
    param(
        [long]$DeviceId = 0L,
        [long]$IncidentId = 0L,
        [string]$ComputerName,
        [string]$IpAddress = $null,
        [string]$DeviceType,
        [string]$IncidentType,
        [string]$Category,
        [string]$IncidentTitle,
        [string]$MetricName = $null,
        $RecoveredValue = $null,
        $ThresholdValue = $null,
        [string]$RecoveredAtIso = $null,
        [string]$FingerprintOverride = $null,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [string]$LogFile,
        [hashtable]$MemoryNotifyStore = $null
    )
    $settings = Get-N8nNotificationSettings -Config $Config
    $fingerprint = if ($FingerprintOverride) {
        $FingerprintOverride
    } elseif ($DeviceId -gt 0) {
        "device:${DeviceId}:incident:${IncidentType}"
    } else {
        "host:$($ComputerName.ToUpperInvariant()):incident:${IncidentType}"
    }
    $recIso = if ($RecoveredAtIso) { $RecoveredAtIso } else { ([datetime]::UtcNow).ToString('o') }

    if ($null -ne $MemoryNotifyStore) {
        if (-not $MemoryNotifyStore.ContainsKey('States')) { return [pscustomobject]@{ Enqueued = $false; Reason = 'no_prior_state'; OutboxId = 0L } }
        $states = $MemoryNotifyStore['States']
        if (-not $states.ContainsKey($fingerprint)) { return [pscustomobject]@{ Enqueued = $false; Reason = 'no_prior_state'; OutboxId = 0L } }
        $st = $states[$fingerprint]
        if ($st.LifecycleState -notin @('pending_alert', 'alert_sent', 'alert_failed')) {
            return [pscustomobject]@{ Enqueued = $false; Reason = 'already_recovered_or_suppressed'; OutboxId = 0L }
        }
        if (-not $st.IsAlertDelivered) {
            $st.LifecycleState = 'suppressed'
            foreach ($ob in @($MemoryNotifyStore['Outbox'])) {
                if ($ob.IncidentFingerprint -eq $fingerprint -and $ob.EventKind -eq 'critical_alert' -and $ob.DeliveryStatus -in @('pending', 'failed')) {
                    $ob.DeliveryStatus = 'suppressed'
                }
            }
            return [pscustomobject]@{ Enqueued = $false; Reason = 'initial_alert_not_delivered'; OutboxId = 0L }
        }
        $st.LifecycleState = 'pending_recovery'
        $st.RecoveredAt = $recIso
        $st.RecoveredMetricValue = $RecoveredValue
        $durMins = [math]::Round(([datetime]::Parse($recIso).ToUniversalTime() - [datetime]::Parse($st.FirstDetectedAt).ToUniversalTime()).TotalMinutes, 1)
        $subject = "[RECOVERED] $ComputerName - $IncidentTitle"
        if ($settings.Mode -eq 'test') { $subject = "[TEST] $subject" }
        $outboxId = [long]$MemoryNotifyStore['NextOutboxId']
        $MemoryNotifyStore['NextOutboxId'] = $outboxId + 1L
        $dedupKey = "recovery:${fingerprint}:$($st.ActiveCycleToken)"
        $payload = @{
            event_kind             = 'recovery_alert'
            incident_fingerprint   = $fingerprint
            category               = $st.Category
            severity               = 'info'
            mode                   = $settings.Mode
            incident_title         = $IncidentTitle
            computer_name          = $ComputerName
            ip_address             = $IpAddress
            device_type            = $DeviceType
            incident_type          = $IncidentType
            incident_id            = if ($IncidentId -gt 0) { $IncidentId } elseif ($st.IncidentId -gt 0) { $st.IncidentId } else { $null }
            metric_name            = $MetricName
            original_metric_value  = $st.OriginalMetricValue
            recovered_metric_value = $RecoveredValue
            threshold_value        = $ThresholdValue
            detected_at            = $st.FirstDetectedAt
            recovered_at           = $recIso
            total_duration_minutes = $durMins
            is_alert_delivered     = $true
            status                 = 'Recovered'
            portal_url             = $settings.PortalUrl
            subject                = $subject
            outbox_id              = $outboxId
            dedup_key              = $dedupKey
        }
        $null = $MemoryNotifyStore['Outbox'].Add([pscustomobject]@{
            Id                  = $outboxId
            EventKind           = 'recovery_alert'
            IncidentFingerprint = $fingerprint
            DedupKey            = $dedupKey
            DeliveryStatus      = 'pending'
            Payload             = $payload
        })
        $pushed = Send-N8nEvent -N8nConfig $Config.N8n -Payload $payload -IsDryRun $IsDryRun -LogFile $LogFile
        return [pscustomobject]@{ Enqueued = $true; Reason = 'enqueued'; OutboxId = $outboxId; WebhookPushed = $pushed }
    }

    if (-not $IsDbActive) {
        return [pscustomobject]@{ Enqueued = $false; Reason = 'db_inactive'; OutboxId = 0L }
    }

    $chkSql = @"
SELECT id, lifecycle_state, is_alert_delivered, active_cycle_token,
       to_char(first_detected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
       COALESCE(original_metric_value::text, ''),
       COALESCE(incident_id::text, ''),
       category
FROM notification_states
WHERE incident_fingerprint = $(ConvertTo-SqlLiteral $fingerprint);
"@
    $stRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $chkSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($stRows.Count -eq 0) {
        return [pscustomobject]@{ Enqueued = $false; Reason = 'no_prior_state'; OutboxId = 0L }
    }
    $p = "$($stRows[0])" -split '\|', 8
    $stateId       = [long]$p[0]
    $lifecycle     = $p[1]
    $delivered     = ($p[2] -in @('t', 'true'))
    $activeToken   = $p[3]
    $firstDetIso   = $p[4]
    $origMetricVal = if ($p[5]) { [double]$p[5] } else { $null }
    $stIncidentId  = if ($p[6]) { [long]$p[6] } else { $IncidentId }
    $stCategory    = if ($p.Count -ge 8 -and $p[7]) { $p[7] } else { $Category }

    if ($lifecycle -notin @('pending_alert', 'alert_sent', 'alert_failed')) {
        return [pscustomobject]@{ Enqueued = $false; Reason = 'already_recovered_or_suppressed'; OutboxId = 0L }
    }

    if (-not $delivered) {
        $supSql = @"
UPDATE notification_states
SET lifecycle_state = 'suppressed', recovered_at = $(ConvertTo-SqlLiteral $recIso)::timestamptz, updated_at = NOW()
WHERE id = $stateId AND is_alert_delivered = FALSE;
UPDATE notification_outbox
SET delivery_status = 'suppressed', last_error = 'Recovered before initial alert was delivered', updated_at = NOW()
WHERE notification_state_id = $stateId AND event_kind = 'critical_alert' AND delivery_status IN ('pending', 'failed');
"@
        Invoke-MonitorSql -DbConfig $Config.Database -Sql $supSql -IsDbActive $IsDbActive | Out-Null
        return [pscustomobject]@{ Enqueued = $false; Reason = 'initial_alert_not_delivered'; OutboxId = 0L }
    }

    $updSql = @"
UPDATE notification_states
SET lifecycle_state = 'pending_recovery',
    recovered_at = $(ConvertTo-SqlLiteral $recIso)::timestamptz,
    recovered_metric_value = $(ConvertTo-SqlNumber $RecoveredValue),
    updated_at = NOW()
WHERE id = $stateId
  AND lifecycle_state IN ('alert_sent', 'alert_failed')
RETURNING ROUND(EXTRACT(EPOCH FROM (recovered_at - first_detected_at)) / 60.0, 1);
"@
    $updRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $updSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($updRows.Count -eq 0) {
        return [pscustomobject]@{ Enqueued = $false; Reason = 'already_recovered'; OutboxId = 0L }
    }
    $durMins = [double]$updRows[0]
    $subject = "[RECOVERED] $ComputerName - $IncidentTitle"
    if ($settings.Mode -eq 'test') { $subject = "[TEST] $subject" }
    $dedupKey = "recovery:${fingerprint}:${activeToken}"
    $devIdSql = if ($DeviceId -gt 0) { "$DeviceId" } else { 'NULL' }
    $incIdSql = if ($stIncidentId -gt 0) { "$stIncidentId" } else { 'NULL' }

    $payload = @{
        event_kind             = 'recovery_alert'
        incident_fingerprint   = $fingerprint
        category               = $stCategory
        severity               = 'info'
        mode                   = $settings.Mode
        incident_title         = $IncidentTitle
        computer_name          = $ComputerName
        ip_address             = $IpAddress
        device_type            = $DeviceType
        incident_type          = $IncidentType
        incident_id            = if ($stIncidentId -gt 0) { $stIncidentId } else { $null }
        metric_name            = $MetricName
        original_metric_value  = $origMetricVal
        recovered_metric_value = $RecoveredValue
        threshold_value        = $ThresholdValue
        detected_at            = $firstDetIso
        recovered_at           = $recIso
        total_duration_minutes = $durMins
        is_alert_delivered     = $true
        status                 = 'Recovered'
        portal_url             = $settings.PortalUrl
        subject                = $subject
    }

    $outSql = @"
INSERT INTO notification_outbox (
    notification_state_id, event_kind, incident_fingerprint, dedup_key,
    device_id, incident_id, computer_name, ip_address, device_type,
    incident_type, category, severity, subject, payload,
    delivery_status, max_attempts
) VALUES (
    $stateId, 'recovery_alert', $(ConvertTo-SqlLiteral $fingerprint), $(ConvertTo-SqlLiteral $dedupKey),
    $devIdSql, $incIdSql, $(ConvertTo-SqlLiteral $ComputerName), $(ConvertTo-SqlLiteral $IpAddress),
    $(ConvertTo-SqlLiteral $DeviceType), $(ConvertTo-SqlLiteral $IncidentType), $(ConvertTo-SqlLiteral $stCategory),
    'info', $(ConvertTo-SqlLiteral $subject), $(ConvertTo-SqlJsonb $payload),
    'pending', $([int]$settings.MaxRetries)
)
ON CONFLICT (dedup_key) DO NOTHING
RETURNING id;
"@
    $outRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $outSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($outRows.Count -eq 0) {
        return [pscustomobject]@{ Enqueued = $false; Reason = 'already_enqueued'; OutboxId = 0L }
    }
    $outboxId = [long]$outRows[0]
    $payload['outbox_id'] = $outboxId
    $payload['dedup_key'] = $dedupKey
    $pushed = Send-N8nEvent -N8nConfig $Config.N8n -Payload $payload -IsDryRun $IsDryRun -LogFile $LogFile
    Write-MonitorLog -Level INFO -LogFile $LogFile -Message "Enqueued recovery notification outbox #$outboxId [$stCategory] for $ComputerName (WebhookPushed=$pushed)"
    return [pscustomobject]@{ Enqueued = $true; Reason = 'enqueued'; OutboxId = $outboxId; WebhookPushed = $pushed }
}

function Test-CompanionAppDatabaseHealth {
    param(
        [string]$HealthUrl = 'http://127.0.0.1:8000/api/health',
        [int]$TimeoutSec = 5,
        [scriptblock]$ProbeOverride = $null
    )
    try {
        $resp = if ($ProbeOverride) {
            & $ProbeOverride $HealthUrl
        } else {
            Invoke-RestMethod -Uri $HealthUrl -Method Get -TimeoutSec $TimeoutSec
        }
        $appStatus = if ($resp -and $resp.PSObject.Properties['status']) { "$($resp.status)".ToLowerInvariant() } else { '' }
        $dbStatus  = if ($resp -and $resp.PSObject.Properties['database'] -and $resp.database -and $resp.database.PSObject.Properties['status']) { "$($resp.database.status)".ToLowerInvariant() } else { '' }
        $healthy   = ($appStatus -eq 'healthy' -and $dbStatus -eq 'connected')
        return [pscustomobject]@{
            Healthy   = $healthy
            AppStatus = $appStatus
            DbStatus  = $dbStatus
            Error     = if ($healthy) { $null } else { "IT Desk health check degraded: status='$appStatus', database='$dbStatus'" }
        }
    } catch {
        return [pscustomobject]@{
            Healthy   = $false
            AppStatus = 'unreachable'
            DbStatus  = 'unreachable'
            Error     = "IT Desk health endpoint unreachable: $($_.Exception.Message)"
        }
    }
}

function Update-LocalDbHealthFallbackState {
    param(
        [bool]$DbHealthy,
        [string]$ErrorMessage = $null,
        [string]$StatePath,
        [pscustomobject]$Config,
        [bool]$IsDryRun,
        [string]$LogFile
    )
    $settings = Get-N8nNotificationSettings -Config $Config
    $state = [ordered]@{
        ConsecutiveFailures = 0
        AlertSent           = $false
        FirstFailedAt       = $null
        LastCheckedAt       = ([datetime]::UtcNow).ToString('o')
    }
    if ($StatePath -and (Test-Path $StatePath)) {
        try {
            $loaded = Get-Content -Path $StatePath -Raw | ConvertFrom-Json
            if ($loaded) {
                $state.ConsecutiveFailures = [int]$loaded.ConsecutiveFailures
                $state.AlertSent = [bool]$loaded.AlertSent
                $state.FirstFailedAt = $loaded.FirstFailedAt
            }
        } catch {}
    }

    if ($DbHealthy) {
        if ($state.AlertSent) {
            $recAt = ([datetime]::UtcNow).ToString('o')
            $dur = if ($state.FirstFailedAt) {
                [math]::Round(([datetime]::Parse($recAt).ToUniversalTime() - [datetime]::Parse($state.FirstFailedAt).ToUniversalTime()).TotalMinutes, 1)
            } else { 0 }
            $recPayload = @{
                event_kind             = 'recovery_alert'
                fallback_direct        = $true
                incident_fingerprint   = 'system:monitoring_db:monitoring_db_unavailable'
                category               = 'monitoring_db_unavailable'
                severity               = 'info'
                mode                   = $settings.Mode
                incident_title         = 'Monitoring Database (proactive_monitor) Connectivity Restored'
                computer_name          = $Config.Environment.MonitoringServer
                ip_address             = $Config.Environment.MonitoringServerIP
                device_type            = 'server'
                incident_type          = 'monitoring_db_unavailable'
                detected_at            = $state.FirstFailedAt
                recovered_at           = $recAt
                total_duration_minutes = $dur
                is_alert_delivered     = $true
                status                 = 'Recovered'
                portal_url             = $settings.PortalUrl
                subject                = $(if ($settings.Mode -eq 'test') { '[TEST] ' } else { '' }) + "[RECOVERED] $($Config.Environment.MonitoringServer) - Monitoring Database Connectivity Restored"
            }
            Send-N8nEvent -N8nConfig $Config.N8n -Payload $recPayload -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        }
        $state.ConsecutiveFailures = 0
        $state.AlertSent = $false
        $state.FirstFailedAt = $null
    } else {
        $state.ConsecutiveFailures++
        if (-not $state.FirstFailedAt) { $state.FirstFailedAt = ([datetime]::UtcNow).ToString('o') }
        if ($state.ConsecutiveFailures -ge $settings.ConfirmDbFailureCycles -and -not $state.AlertSent) {
            $critPayload = @{
                event_kind           = 'critical_alert'
                fallback_direct      = $true
                incident_fingerprint = 'system:monitoring_db:monitoring_db_unavailable'
                category             = 'monitoring_db_unavailable'
                severity             = 'critical'
                mode                 = $settings.Mode
                incident_title       = 'Monitoring Database (proactive_monitor) Unavailable'
                computer_name        = $Config.Environment.MonitoringServer
                ip_address           = $Config.Environment.MonitoringServerIP
                device_type          = 'server'
                incident_type        = 'monitoring_db_unavailable'
                detected_at          = $state.FirstFailedAt
                status               = 'Active'
                description          = "PostgreSQL connectivity check to proactive_monitor failed for $($state.ConsecutiveFailures) consecutive cycles: $ErrorMessage"
                required_action      = 'Check postgresql-x64-16 service and proactive_monitor health on MON-SERVER.'
                portal_url           = $settings.PortalUrl
                subject              = $(if ($settings.Mode -eq 'test') { '[TEST] ' } else { '' }) + "[CRITICAL] $($Config.Environment.MonitoringServer) - Monitoring Database Unavailable"
            }
            $sent = Send-N8nEvent -N8nConfig $Config.N8n -Payload $critPayload -IsDryRun $IsDryRun -LogFile $LogFile
            if ($sent) { $state.AlertSent = $true }
        }
    }

    if ($StatePath -and -not $IsDryRun) {
        try {
            $dir = Split-Path $StatePath -Parent
            if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            ($state | ConvertTo-Json -Depth 4) | Set-Content -Path $StatePath -Encoding UTF8 -Force
        } catch {}
    }
    return [pscustomobject]$state
}

function Invoke-RemediationFailureNotification {
    param(
        [long]$DeviceId = 0L,
        [string]$ComputerName,
        [string]$IpAddress = $null,
        [string]$DeviceType,
        [string]$PolicyId,
        [string]$RemediationStatus,
        [string]$FailureReason,
        [string]$SafetyClassification = 'APPROVED_AUTONOMOUS',
        [bool]$SupportsNotifyOutbox = $false,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [string]$LogFile,
        [hashtable]$MemoryNotifyStore = $null
    )
    if ($SafetyClassification -ne 'APPROVED_AUTONOMOUS') { return }
    $incType = "remediation_failed:$PolicyId"
    $hostKey = if ($ComputerName) { "$ComputerName".Trim().ToUpperInvariant() } else { 'UNKNOWN' }
    $fp = "remediation:${hostKey}:${PolicyId}"

    if ($RemediationStatus -eq 'succeeded') {
        if ($DeviceId -gt 0 -and $IsDbActive) {
            Resolve-Incident -DeviceId $DeviceId -ComputerName $ComputerName -Department '' -IncidentType $incType -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        }
        if ($SupportsNotifyOutbox -or $null -ne $MemoryNotifyStore) {
            Enqueue-RecoveryNotification -DeviceId $DeviceId -ComputerName $ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                -IncidentType $incType -Category 'remediation_failed' -IncidentTitle "Approved Remediation Recovered ($PolicyId)" `
                -FingerprintOverride $fp -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
        }
        return
    }

    if ($RemediationStatus -notin @('failed', 'verification_failed')) { return }

    $incId = 0L
    if ($DeviceId -gt 0 -and $IsDbActive) {
        $incId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $ComputerName -Department '' -IncidentType $incType `
            -Severity 'critical' -Summary "Approved remediation '$PolicyId' failed ($RemediationStatus): $FailureReason" `
            -Details @{ policy_id = $PolicyId; status = $RemediationStatus; reason = $FailureReason } `
            -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile
    }
    if ($SupportsNotifyOutbox -or $null -ne $MemoryNotifyStore) {
        Enqueue-CriticalNotification -DeviceId $DeviceId -IncidentId $incId -ComputerName $ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
            -IncidentType $incType -Category 'remediation_failed' -Severity 'critical' `
            -IncidentTitle "Approved Remediation Failed ($PolicyId)" `
            -Description "Approved remediation '$PolicyId' ended with status '$RemediationStatus' on $ComputerName. Details: $FailureReason" `
            -RequiredAction 'Manual IT review and intervention required.' `
            -RemediationStatus $RemediationStatus -FingerprintOverride $fp `
            -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
    }
}

function Invoke-SecurityLockoutBurstCheck {
    param(
        [object[]]$LockoutEvents,
        [long]$DcDeviceId = 0L,
        [string]$DcName = 'DC',
        [string]$DcIp = '10.0.0.5',
        [int]$BurstThreshold = 3,
        [bool]$SupportsNotifyOutbox = $false,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [string]$LogFile,
        [hashtable]$MemoryNotifyStore = $null
    )
    if (-not $LockoutEvents -or $LockoutEvents.Count -eq 0) { return @() }
    $grouped = $LockoutEvents | Group-Object -Property @{ Expression = { $_.Properties[0].Value } }
    $triggered = @()
    foreach ($grp in $grouped) {
        $user = "$($grp.Name)"
        if (-not $user) { continue }
        $cnt = [int]$grp.Count
        if ($cnt -lt $BurstThreshold) { continue }
        $callerPc = "$($grp.Group[0].Properties[1].Value)"
        $incType = "security_lockout_burst:$user"
        $fp = "security:ad_lockout_burst:$($user.ToUpperInvariant())"
        $incId = 0L
        if ($DcDeviceId -gt 0 -and $IsDbActive) {
            $incId = Open-OrUpdateIncident -DeviceId $DcDeviceId -ComputerName $DcName -Department 'IT' `
                -IncidentType $incType -Severity 'critical' `
                -Summary "Verified AD account lockout burst (Event 4740 x$cnt) for user '$user' from '$callerPc'." `
                -Details @{ event_id = 4740; username = $user; caller_pc = $callerPc; count = $cnt; threshold = $BurstThreshold } `
                -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile
        }
        if ($SupportsNotifyOutbox -or $null -ne $MemoryNotifyStore) {
            $res = Enqueue-CriticalNotification -DeviceId $DcDeviceId -IncidentId $incId -ComputerName $DcName -IpAddress $DcIp -DeviceType 'dc' `
                -IncidentType $incType -Category 'security_incident' -Severity 'critical' `
                -IncidentTitle "Verified AD Account Lockout Burst ($user)" `
                -Description "Event ID 4740 detected $cnt lockouts for account '$user' (Caller PC: $callerPc) within the lookback window." `
                -RequiredAction 'Verify account security and investigate repeated failed logons.' `
                -MetricName 'Lockout Events (4740)' -CurrentValue $cnt -ThresholdValue $BurstThreshold `
                -FingerprintOverride $fp -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore
            $triggered += $res
        }
    }
    return $triggered
}

function Test-RemediationAuditSchema {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return $false }
    try {
        $sql = @"
SELECT COUNT(*)
FROM information_schema.columns
WHERE table_schema = 'public'
  AND table_name = 'remediation_logs'
  AND column_name IN ('remediation_id', 'status', 'verification_result', 'is_dry_run');
"@
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        return ($rows.Count -gt 0 -and [int]$rows[0] -ge 4)
    } catch {
        return $false
    }
}

function Test-RemediationPolicySchema {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return $false }
    try {
        $sql = @"
SELECT COUNT(*)
FROM information_schema.tables
WHERE table_schema = 'public'
  AND table_name IN ('remediation_policies', 'remediation_policy_audit');
"@
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        return ($rows.Count -gt 0 -and [int]$rows[0] -ge 2)
    } catch {
        return $false
    }
}

function Test-RemediationPolicyLogColumns {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return $false }
    try {
        $sql = @"
SELECT COUNT(*)
FROM information_schema.columns
WHERE table_schema = 'public'
  AND table_name = 'remediation_logs'
  AND column_name IN ('policy_version', 'safety_classification', 'target_scope');
"@
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        return ($rows.Count -gt 0 -and [int]$rows[0] -ge 3)
    } catch {
        return $false
    }
}

function Get-ImmutablePolicySafetyCeiling {
    <#
    .SYNOPSIS
        Code-level non-overridable safety ceiling for every known policy ID.
        Prevents JSON, config, or DB tampering from elevating PROHIBITED or DIAGNOSTIC_ONLY policies
        or enabling server remediation.
    #>
    return @{
        'REM-MON-STALE-LOCK-RECOVERY'      = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'monitoring_engine' }
        'REM-MON-CACHE-SELFHEAL'           = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'monitoring_engine' }
        'REM-MON-LOG-RETENTION-CLEANUP'    = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'monitoring_engine' }
        'REM-MON-INCOMPLETE-CYCLE-RECOVERY'= @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'monitoring_engine' }
        'REM-MON-STALE-DNS-RECONCILE'      = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'monitoring_engine' }
        'REM-CLIENT-WER-TEMP-CLEANUP'      = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'client_device' }
        'REM-CLIENT-MON-ARTIFACT-CLEANUP'  = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'client_device' }
        'REM-SVC-START-SPOOLER'            = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'client_device' }
        'REM-SVC-START-ALLOWLIST'          = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'client_device' }
        'REM-CLIENT-DNS-FLUSH-PENDING'     = @{ MaxClass = 'APPROVED_AUTONOMOUS'; Mutating = $true;  Scope = 'client_device' }
        'DIAG-STUCK-PRINT-QUEUE'           = @{ MaxClass = 'DIAGNOSTIC_ONLY';     Mutating = $false; Scope = 'client_device' }
        'DIAG-DISK-PRESSURE'               = @{ MaxClass = 'DIAGNOSTIC_ONLY';     Mutating = $false; Scope = 'client_device' }
        'DIAG-HIGH-RESOURCE'               = @{ MaxClass = 'DIAGNOSTIC_ONLY';     Mutating = $false; Scope = 'client_device' }
        'DIAG-WINRM-KERBEROS'              = @{ MaxClass = 'DIAGNOSTIC_ONLY';     Mutating = $false; Scope = 'client_device' }
        'DIAG-WU-CACHE-HEALTH'             = @{ MaxClass = 'DIAGNOSTIC_ONLY';     Mutating = $false; Scope = 'client_device' }
        'DIAG-TIME-SYNC-SKEW'              = @{ MaxClass = 'DIAGNOSTIC_ONLY';     Mutating = $false; Scope = 'client_device' }
        'PROHIB-PROC-TERMINATE'            = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-DEVICE-REBOOT'             = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-PRINT-QUEUE-CLEAR'         = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-TEMP-USER-DELETE'          = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-SERVER-REMEDIATION'        = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-WU-CACHE-RESET'            = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-TIME-SERVICE-MUTATION'     = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
        'PROHIB-GPO-REMOTE-REFRESH'        = @{ MaxClass = 'PROHIBITED';          Mutating = $false; Scope = 'prohibited' }
    }
}

function Get-RemediationPolicyRegistry {
    <#
    .SYNOPSIS
        Loads centralized remediation policy registry from config/remediation.policies.json,
        merges authorized DB or config overrides, and enforces immutable anti-tamper ceilings.
        Fails closed (Valid = $false) if the registry file is missing/corrupted or DB policy read fails.
    #>
    param(
        [string]$PolicyFilePath = $null,
        [pscustomobject]$Config = $null,
        [bool]$IsDbActive = $false,
        [bool]$SupportsPolicyDb = $false
    )

    if (-not $PolicyFilePath) {
        $cfgDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'config'
        $PolicyFilePath = Join-Path $cfgDir 'remediation.policies.json'
    }

    if (-not (Test-Path $PolicyFilePath)) {
        return [pscustomobject]@{
            Valid    = $false
            Error    = "Policy registry file not found: $PolicyFilePath"
            Policies = @{}
        }
    }

    try {
        $raw = Get-Content -Path $PolicyFilePath -Raw -ErrorAction Stop
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        if (-not $parsed -or -not $parsed.PSObject.Properties['policies'] -or -not $parsed.policies) {
            throw 'Policy registry JSON missing policies array'
        }
    } catch {
        return [pscustomobject]@{
            Valid    = $false
            Error    = "Policy registry file unreadable or corrupted: $($_.Exception.Message)"
            Policies = @{}
        }
    }

    $ceilings = Get-ImmutablePolicySafetyCeiling
    $policies = @{}

    foreach ($p in @($parsed.policies)) {
        $polId = if ($p.PSObject.Properties['policy_id']) { "$($p.policy_id)".Trim() } else { '' }
        if (-not $polId -or -not $ceilings.ContainsKey($polId)) { continue }

        $ceil = $ceilings[$polId]
        $cls  = if ($p.PSObject.Properties['safety_classification']) { "$($p.safety_classification)".Trim() } else { 'DISABLED_PENDING_REVIEW' }
        $en   = if ($p.PSObject.Properties['is_enabled']) { [bool]$p.is_enabled } else { $false }
        $canAuth = if ($p.PSObject.Properties['can_authorize']) { [bool]$p.can_authorize } else { $false }
        $tampered = $false

        # Enforce immutable ceiling: PROHIBITED and DIAGNOSTIC_ONLY cannot be elevated
        if ($ceil.MaxClass -eq 'PROHIBITED') {
            if ($cls -ne 'PROHIBITED' -or $en) { $tampered = $true }
            $cls = 'PROHIBITED'
            $en = $false
            $canAuth = $false
        } elseif ($ceil.MaxClass -eq 'DIAGNOSTIC_ONLY') {
            if ($cls -notin @('DIAGNOSTIC_ONLY', 'PROHIBITED')) { $tampered = $true; $cls = 'DIAGNOSTIC_ONLY' }
            $canAuth = $false
        }

        # Enforce server exclusion on eligible_device_types (strip 'server'/'dc')
        $rawTypes = if ($p.PSObject.Properties['eligible_device_types'] -and $p.eligible_device_types) { @($p.eligible_device_types) } else { @() }
        if (@($rawTypes | Where-Object { "$_".Trim().ToLowerInvariant() -in @('server', 'dc', 'domain_controller') }).Count -gt 0) {
            $tampered = $true
        }
        $safeTypes = if ($ceil.Scope -eq 'monitoring_engine') {
            @('monitoring_engine')
        } elseif ($ceil.Scope -eq 'prohibited') {
            @()
        } else {
            @($rawTypes | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ -in @('workstation', 'laptop') })
        }

        $policies[$polId] = [pscustomobject]@{
            PolicyId               = $polId
            Name                   = "$($p.name)"
            Description            = "$($p.description)"
            SafetyClassification   = $cls
            Enabled                = $en
            CanAuthorize           = $canAuth
            TargetScope            = $ceil.Scope
            Mutating               = [bool]$ceil.Mutating
            EligibleDeviceTypes    = $safeTypes
            TriggerConditions      = "$($p.trigger_conditions)"
            Prerequisites          = "$($p.prerequisites)"
            ExecutionFunction      = "$($p.execution_function)"
            VerificationFunction   = "$($p.verification_function)"
            CooldownMinutes        = if ($p.PSObject.Properties['cooldown_minutes']) { [int]$p.cooldown_minutes } else { 30 }
            MaxAttemptsPerIncident = if ($p.PSObject.Properties['max_attempts_per_incident']) { [int]$p.max_attempts_per_incident } else { 1 }
            TimeoutSeconds         = if ($p.PSObject.Properties['timeout_seconds']) { [int]$p.timeout_seconds } else { 15 }
            RollbackBehavior       = "$($p.rollback_behavior)"
            PolicyVersion          = if ($p.PSObject.Properties['policy_version'] -and $p.policy_version) { "$($p.policy_version)" } else { '1.0' }
            ApprovedBy             = if ($p.PSObject.Properties['approved_by']) { $p.approved_by } else { $null }
            ApprovedAt             = if ($p.PSObject.Properties['approved_at']) { $p.approved_at } else { $null }
            TamperBlocked          = $tampered
        }
    }

    # Merge config-level one-time PolicyOverrides (AutoRemediation.PolicyOverrides.<PolicyId>)
    if ($Config -and $Config.PSObject.Properties['AutoRemediation'] -and $Config.AutoRemediation -and
        $Config.AutoRemediation.PSObject.Properties['PolicyOverrides'] -and $Config.AutoRemediation.PolicyOverrides) {
        foreach ($prop in $Config.AutoRemediation.PolicyOverrides.PSObject.Properties) {
            $polId = $prop.Name
            if (-not $policies.ContainsKey($polId)) { continue }
            $ov = $prop.Value
            $pol = $policies[$polId]
            $ceil = $ceilings[$polId]

            if ($ceil.MaxClass -eq 'PROHIBITED') {
                $pol.TamperBlocked = $true
                $pol.SafetyClassification = 'PROHIBITED'
                $pol.Enabled = $false
                continue
            }
            if ($ceil.MaxClass -eq 'DIAGNOSTIC_ONLY') {
                if ($ov.PSObject.Properties['safety_classification'] -and "$($ov.safety_classification)" -eq 'APPROVED_AUTONOMOUS') {
                    $pol.TamperBlocked = $true
                }
                continue
            }
            if ($ov.PSObject.Properties['is_enabled']) {
                $wantEnabled = [bool]$ov.is_enabled
                $pol.Enabled = $wantEnabled
                if ($wantEnabled -and $pol.SafetyClassification -eq 'DISABLED_PENDING_REVIEW') {
                    $pol.SafetyClassification = 'APPROVED_AUTONOMOUS'
                } elseif (-not $wantEnabled -and $pol.SafetyClassification -eq 'APPROVED_AUTONOMOUS') {
                    $pol.SafetyClassification = 'DISABLED_PENDING_REVIEW'
                }
            }
            if ($ov.PSObject.Properties['safety_classification'] -and "$($ov.safety_classification)" -in @('APPROVED_AUTONOMOUS', 'DISABLED_PENDING_REVIEW')) {
                $pol.SafetyClassification = "$($ov.safety_classification)"
                if ($pol.SafetyClassification -eq 'DISABLED_PENDING_REVIEW') { $pol.Enabled = $false }
            }
        }
    }

    # Merge DB remediation_policies overrides when migration 006 is applied (fail closed if DB query fails)
    if ($IsDbActive -and $SupportsPolicyDb) {
        try {
            $sql = @'
SELECT policy_id || '|' || safety_classification || '|' || is_enabled || '|' || COALESCE(approved_by,'') || '|' || COALESCE(TO_CHAR(approved_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),'') FROM remediation_policies;
'@
            $rows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            foreach ($r in $rows) {
                $parts = "$r" -split '\|', 5
                if ($parts.Count -lt 3) { continue }
                $polId = $parts[0].Trim()
                if (-not $policies.ContainsKey($polId)) { continue }
                $pol = $policies[$polId]
                $ceil = $ceilings[$polId]
                $dbCls = $parts[1].Trim()
                $dbEn = ($parts[2].Trim().ToLowerInvariant() -in @('t', 'true'))

                if ($ceil.MaxClass -eq 'PROHIBITED') {
                    if ($dbCls -ne 'PROHIBITED' -or $dbEn) { $pol.TamperBlocked = $true }
                    $pol.SafetyClassification = 'PROHIBITED'
                    $pol.Enabled = $false
                    continue
                }
                if ($ceil.MaxClass -eq 'DIAGNOSTIC_ONLY') {
                    if ($dbCls -notin @('DIAGNOSTIC_ONLY', 'PROHIBITED')) { $pol.TamperBlocked = $true; $dbCls = 'DIAGNOSTIC_ONLY' }
                    $pol.SafetyClassification = $dbCls
                    $pol.Enabled = $dbEn
                    continue
                }
                if ($dbCls -in @('APPROVED_AUTONOMOUS', 'DISABLED_PENDING_REVIEW')) {
                    $pol.SafetyClassification = $dbCls
                    $pol.Enabled = ($dbEn -and $dbCls -eq 'APPROVED_AUTONOMOUS')
                }
                if ($parts.Count -ge 4 -and $parts[3]) { $pol.ApprovedBy = $parts[3] }
                if ($parts.Count -ge 5 -and $parts[4]) { $pol.ApprovedAt = $parts[4] }
            }
        } catch {
            return [pscustomobject]@{
                Valid    = $false
                Error    = "Failed to query remediation_policies from DB: $($_.Exception.Message)"
                Policies = @{}
            }
        }
    }

    return [pscustomobject]@{
        Valid    = $true
        Error    = $null
        Policies = $policies
    }
}

function Resolve-RemediationPolicyId {
    param(
        [string]$IncidentType,
        [string]$TargetName
    )
    if (-not $IncidentType) { return $null }
    switch -Regex ($IncidentType) {
        '^spooler_issue$' {
            if ($TargetName -eq 'Spooler') { return 'REM-SVC-START-SPOOLER' }
            return 'DIAG-STUCK-PRINT-QUEUE'
        }
        '^stuck_print_queue$' { return 'DIAG-STUCK-PRINT-QUEUE' }
        '^service_stopped:.+' { return 'REM-SVC-START-ALLOWLIST' }
        '^disk_high_wer_temp$' { return 'REM-CLIENT-WER-TEMP-CLEANUP' }
        '^client_mon_artifact$' { return 'REM-CLIENT-MON-ARTIFACT-CLEANUP' }
        '^dns_flush_client$' { return 'REM-CLIENT-DNS-FLUSH-PENDING' }
        '^disk_high$' { return 'DIAG-DISK-PRESSURE' }
        '^wu_cache_health$' { return 'DIAG-WU-CACHE-HEALTH' }
        '^time_sync_skew$' { return 'DIAG-TIME-SYNC-SKEW' }
        '^(cpu_high|ram_high)$' { return 'DIAG-HIGH-RESOURCE' }
        '^(winrm_blocked|winrm_error)$' { return 'DIAG-WINRM-KERBEROS' }
        '^mon_stale_locks$' { return 'REM-MON-STALE-LOCK-RECOVERY' }
        '^mon_cache_selfheal$' { return 'REM-MON-CACHE-SELFHEAL' }
        '^mon_log_cleanup$' { return 'REM-MON-LOG-RETENTION-CLEANUP' }
        '^mon_incomplete_cycles$' { return 'REM-MON-INCOMPLETE-CYCLE-RECOVERY' }
        '^mon_stale_dns$' { return 'REM-MON-STALE-DNS-RECONCILE' }
        '^terminate_process$' { return 'PROHIB-PROC-TERMINATE' }
        '^reboot_device$' { return 'PROHIB-DEVICE-REBOOT' }
        '^clear_print_queue$' { return 'PROHIB-PRINT-QUEUE-CLEAR' }
        '^delete_user_files$' { return 'PROHIB-TEMP-USER-DELETE' }
        '^server_remediation$' { return 'PROHIB-SERVER-REMEDIATION' }
        '^wu_cache_reset$' { return 'PROHIB-WU-CACHE-RESET' }
        '^time_service_mutation$' { return 'PROHIB-TIME-SERVICE-MUTATION' }
        '^gpo_remote_refresh$' { return 'PROHIB-GPO-REMOTE-REFRESH' }
        default { return $null }
    }
}

function Get-DbRemediationMasterSwitch {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive) { return $false }
    $sql = "SELECT setting_value FROM monitoring_settings WHERE setting_key = 'remediation_enabled' LIMIT 1;"
    $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return $false }
    return ("$($rows[0])".Trim().ToLowerInvariant() -eq 'true')
}

function Get-ApprovedRemediationSpec {
    param(
        [string]$IncidentType,
        [string]$TargetName,
        [string]$DeviceType
    )
    if (-not $IncidentType -or -not $TargetName -or -not $DeviceType) { return $null }

    $normType = "$DeviceType".Trim().ToLowerInvariant()
    # Mandatory server protection: NEVER approve any remediation spec for server, dc, or unknown device types.
    if ($normType -notin @('workstation', 'laptop')) { return $null }

    if ($IncidentType -eq 'spooler_issue' -and $TargetName -eq 'Spooler') {
        return [pscustomobject]@{
            RemediationId  = 'REM-SVC-START-SPOOLER'
            ActionName     = 'start_service'
            TargetName     = 'Spooler'
            Description    = 'Start stopped Print Spooler service on verified Windows client'
            MaxPerIncident = 1
        }
    }

    if ($IncidentType -like 'service_stopped:*') {
        $svc = $IncidentType.Substring('service_stopped:'.Length)
        if ($svc -and $svc -eq $TargetName) {
            return [pscustomobject]@{
                RemediationId  = 'REM-SVC-START-ALLOWLIST'
                ActionName     = 'start_service'
                TargetName     = $svc
                Description    = "Start stopped allowlisted service '$svc' on $normType"
                MaxPerIncident = 1
            }
        }
    }

    if ($IncidentType -eq 'disk_high_wer_temp') {
        return [pscustomobject]@{
            RemediationId  = 'REM-CLIENT-WER-TEMP-CLEANUP'
            ActionName     = 'clean_wer_temp'
            TargetName     = 'C:\ProgramData\Microsoft\Windows\WER\Temp'
            Description    = "Remove orphaned *.tmp >=14d inside C:\ProgramData\Microsoft\Windows\WER\Temp on $normType"
            MaxPerIncident = 1
        }
    }

    if ($IncidentType -eq 'client_mon_artifact') {
        return [pscustomobject]@{
            RemediationId  = 'REM-CLIENT-MON-ARTIFACT-CLEANUP'
            ActionName     = 'clean_monitor_temp'
            TargetName     = 'C:\ProgramData\ProactiveMonitor\Temp'
            Description    = "Remove orphaned proactive_*.tmp >=1d inside C:\ProgramData\ProactiveMonitor\Temp on $normType"
            MaxPerIncident = 1
        }
    }

    return $null
}

function Test-RemediationDeviceSafety {
    <#
    .SYNOPSIS
        Fail-closed, non-overridable server protection & device classification gate.
        Enforced at the lowest level before any remote remediation command can execute.
    #>
    param(
        [string]$ComputerName,
        [string]$DeviceType,
        [string]$IpAddress = $null,
        [string]$DbOsName = $null,
        [string]$OsName = $null,
        [string]$ProductType = $null,
        [string]$InstallationType = $null,
        [bool]$IsLocal = $false,
        [pscustomobject]$Config = $null,
        [bool]$RequireVerifiedClientOs = $false
    )

    $mkBlock = {
        param([string]$Code, [string]$Reason)
        return [pscustomobject]@{
            Allowed    = $false
            ReasonCode = $Code
            Reason     = "${Code}: $Reason"
        }
    }

    if (-not $ComputerName -or -not "$ComputerName".Trim()) {
        return (& $mkBlock 'unknown_device_type' 'missing target computer name')
    }

    # Non-overridable explicit infrastructure server & DC identities (independent of config allowlists)
    $protectedHosts = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($h in @('MON-SERVER', 'MON-SERVER.CORP.EXAMPLE.COM', 'DC', 'DC.CORP.EXAMPLE.COM', 'DC-01', 'DC-01.CORP.EXAMPLE.COM', 'LOCALHOST')) {
        $null = $protectedHosts.Add($h)
    }
    if ($Config -and $Config.PSObject.Properties['Environment'] -and $Config.Environment) {
        foreach ($propName in @('MonitoringServer', 'DomainController')) {
            if ($Config.Environment.PSObject.Properties[$propName] -and $Config.Environment.$propName) {
                $val = "$($Config.Environment.$propName)".Trim()
                if ($val) {
                    $null = $protectedHosts.Add($val)
                    $null = $protectedHosts.Add(($val -split '\.')[0])
                }
            }
        }
    }

    $protectedIps = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ip in @('10.0.0.10', '10.0.0.5', '127.0.0.1', '::1')) {
        $null = $protectedIps.Add($ip)
    }
    if ($Config -and $Config.PSObject.Properties['Environment'] -and $Config.Environment) {
        foreach ($ipProp in @('MonitoringServerIP', 'DomainControllerIP')) {
            if ($Config.Environment.PSObject.Properties[$ipProp] -and $Config.Environment.$ipProp) {
                $null = $protectedIps.Add("$($Config.Environment.$ipProp)".Trim())
            }
        }
    }

    $fullHost  = "$ComputerName".Trim()
    $shortHost = ($fullHost -split '\.')[0]
    $normIp    = if ($IpAddress) { "$IpAddress".Trim() } else { '' }

    if ($protectedHosts.Contains($fullHost) -or $protectedHosts.Contains($shortHost) -or
        $protectedIps.Contains($fullHost) -or ($normIp -and $protectedIps.Contains($normIp))) {
        return (& $mkBlock 'server_never_touch' "protected infrastructure server/DC '$ComputerName' is permanently excluded from automatic remediation")
    }

    if ($IsLocal) {
        $localHost = if ($env:COMPUTERNAME) { "$($env:COMPUTERNAME)".Trim() } else { '' }
        if ($localHost -and $protectedHosts.Contains($localHost)) {
            return (& $mkBlock 'server_never_touch' "local monitoring host '$localHost' is permanently excluded from automatic remediation")
        }
    }

    # Explicit server/DC/unknown device_type checks (fail closed)
    $normType = if ($DeviceType) { "$DeviceType".Trim().ToLowerInvariant() } else { '' }
    if ($normType -in @('server', 'dc', 'domain_controller', 'domain controller', 'member_server', 'hypervisor')) {
        return (& $mkBlock 'server_never_touch' "device classification '$normType' on '$ComputerName' is permanently excluded from automatic remediation")
    }
    if ($normType -notin @('workstation', 'laptop')) {
        return (& $mkBlock 'unknown_device_type' "device classification '$DeviceType' on '$ComputerName' is missing, unknown, or not an eligible workstation/laptop")
    }

    # Check both DB os_name and live OS metadata for server OS indicators or non-client OS
    $serverOsPattern = '(?i)(Windows\s+Server|Server\s+20\d{2}|Datacenter|Domain\s+Controller|Hyper-V\s+Server|Storage\s+Server|Essentials\s+Server|Server\s+Standard)'
    $clientOsPattern = '(?i)(Windows\s+(10|11|7|8|8\.1|Vista|XP|Client)|Microsoft\s+Windows\s+(10|11))'

    foreach ($osLabel in @(@{ Src = 'database'; Val = $DbOsName }, @{ Src = 'live_os'; Val = $OsName })) {
        $v = if ($osLabel.Val) { "$($osLabel.Val)".Trim() } else { '' }
        if (-not $v) { continue }
        if ($v -match $serverOsPattern) {
            return (& $mkBlock 'server_never_touch' "$($osLabel.Src) OS '$v' on '$ComputerName' identifies a Windows Server")
        }
        if ($v -notmatch $clientOsPattern) {
            return (& $mkBlock 'unknown_device_type' "$($osLabel.Src) OS '$v' on '$ComputerName' cannot be verified as a Windows client OS")
        }
    }

    $pt = if ($ProductType -and "$ProductType".Trim() -and "$ProductType".Trim() -ine 'Unknown') { "$ProductType".Trim() } else { $null }
    $it = if ($InstallationType -and "$InstallationType".Trim() -and "$InstallationType".Trim() -ine 'Unknown') { "$InstallationType".Trim() } else { $null }

    if ($pt) {
        if ($pt -in @('ServerNT', 'LanmanNT')) {
            return (& $mkBlock 'server_never_touch' "OS ProductType '$pt' on '$ComputerName' indicates Windows Server or Domain Controller")
        }
        if ($pt -ine 'WinNT') {
            return (& $mkBlock 'unknown_device_type' "OS ProductType '$pt' on '$ComputerName' is not a Windows client (WinNT)")
        }
    }

    if ($it) {
        if ($it -match '(?i)Server') {
            return (& $mkBlock 'server_never_touch' "OS InstallationType '$it' on '$ComputerName' indicates Windows Server")
        }
        if ($it -ine 'Client') {
            return (& $mkBlock 'unknown_device_type' "OS InstallationType '$it' on '$ComputerName' is not Client")
        }
    }

    if ($RequireVerifiedClientOs) {
        if (-not $pt -or $pt -ine 'WinNT') {
            return (& $mkBlock 'unknown_device_type' "live OS ProductType could not be confidently verified as WinNT on '$ComputerName'")
        }
        if ($it -and $it -ine 'Client') {
            return (& $mkBlock 'unknown_device_type' "live OS InstallationType '$it' does not match Client on '$ComputerName'")
        }
    }

    return [pscustomobject]@{
        Allowed    = $true
        ReasonCode = 'eligible_workstation'
        Reason     = $null
    }
}

function Resolve-StaleRemediationLocks {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive,
        [bool]$SupportsRichAudit = $false,
        [int]$StaleMinutes = 5,
        [string]$LogFile = $null
    )
    if (-not $IsDbActive -or -not $SupportsRichAudit) { return 0 }
    $sql = @"
UPDATE remediation_logs
SET status = 'failed',
    success = FALSE,
    verification_result = 'Interrupted (unverified)',
    failure_reason = 'interrupted: previous monitoring cycle terminated before completing remediation',
    result_message = 'Interrupted: previous monitoring cycle terminated before completing remediation',
    updated_at = NOW()
WHERE status = 'running'
  AND executed_at < NOW() - ($StaleMinutes * INTERVAL '1 minute')
RETURNING id;
"@
    $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $count = $rows.Count
    if ($count -gt 0) {
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Recovered $count stale 'running' remediation audit record(s) from an interrupted cycle."
    }
    return $count
}

function Test-RemediationCooldown {
    param(
        [long]$DeviceId,
        [long]$IncidentId = 0,
        [string]$ServiceName,
        [string]$RemediationId = $null,
        [int]$CooldownMinutes,
        [int]$MaxPerIncident = 1,
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive,
        [bool]$SupportsRichAudit = $false
    )
    if (-not $IsDbActive -or $DeviceId -le 0) {
        return [pscustomobject]@{ Blocked = $false; Reason = $null }
    }

    $policyScopeSql = if ($SupportsRichAudit -and $RemediationId) {
        "(remediation_id = $(ConvertTo-SqlLiteral $RemediationId) OR (remediation_id IS NULL AND target_name = $(ConvertTo-SqlLiteral $ServiceName)))"
    } else {
        "target_name = $(ConvertTo-SqlLiteral $ServiceName)"
    }

    if ($CooldownMinutes -gt 0) {
        $sqlCd = if ($SupportsRichAudit) {
            @"
SELECT COUNT(*)
FROM remediation_logs
WHERE device_id = $DeviceId
  AND $policyScopeSql
  AND (
      status IN ('running', 'succeeded', 'failed', 'verification_failed')
      OR (status = 'skipped' AND COALESCE(failure_reason, '') LIKE 'no_eligible_artifacts%')
  )
  AND executed_at >= NOW() - ($CooldownMinutes * INTERVAL '1 minute');
"@
        } else {
            @"
SELECT COUNT(*)
FROM remediation_logs
WHERE device_id = $DeviceId
  AND target_name = $(ConvertTo-SqlLiteral $ServiceName)
  AND (
      (
          COALESCE(result_message, '') NOT LIKE '[skipped]%'
          AND COALESCE(result_message, '') NOT LIKE '[blocked]%'
          AND COALESCE(result_message, '') NOT LIKE '[dry_run]%'
      )
      OR COALESCE(result_message, '') LIKE '%no_eligible_artifacts%'
  )
  AND executed_at >= NOW() - ($CooldownMinutes * INTERVAL '1 minute');
"@
        }
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sqlCd -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count -gt 0 -and [int]$rows[0] -gt 0) {
            $scopeLabel = if ($RemediationId) { "$RemediationId ($ServiceName)" } else { $ServiceName }
            return [pscustomobject]@{ Blocked = $true; Reason = "Skipped: $CooldownMinutes-min cooldown active for $scopeLabel" }
        }
    }

    if ($IncidentId -gt 0 -and $MaxPerIncident -gt 0) {
        $sqlInc = if ($SupportsRichAudit) {
            @"
SELECT COUNT(*)
FROM remediation_logs
WHERE incident_id = $IncidentId
  AND device_id = $DeviceId
  AND $policyScopeSql
  AND status IN ('running', 'succeeded', 'failed', 'verification_failed');
"@
        } else {
            @"
SELECT COUNT(*)
FROM remediation_logs
WHERE incident_id = $IncidentId
  AND device_id = $DeviceId
  AND target_name = $(ConvertTo-SqlLiteral $ServiceName)
  AND COALESCE(result_message, '') NOT LIKE '[skipped]%'
  AND COALESCE(result_message, '') NOT LIKE '[blocked]%'
  AND COALESCE(result_message, '') NOT LIKE '[dry_run]%';
"@
        }
        $incRows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sqlInc -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($incRows.Count -gt 0 -and [int]$incRows[0] -ge $MaxPerIncident) {
            $scopeLabel = if ($RemediationId) { "$RemediationId on " } else { '' }
            return [pscustomobject]@{ Blocked = $true; Reason = "Skipped: ${scopeLabel}incident #$IncidentId already reached max remediation attempts ($MaxPerIncident)" }
        }
    }

    return [pscustomobject]@{ Blocked = $false; Reason = $null }
}

function Save-RemediationLog {
    param(
        [long]$DeviceId = 0,
        [long]$IncidentId = 0,
        [string]$RemediationId = $null,
        [string]$ActionName,
        [string]$TargetName,
        [string]$Status = 'succeeded',
        [string]$Description = $null,
        [string]$ExecutionResult = $null,
        [string]$VerificationResult = $null,
        [string]$FailureReason = $null,
        [bool]$IsDryRun = $false,
        [bool]$Success,
        [string]$ResultMessage,
        [int]$DurationMs = 0,
        [long]$UpdateLogId = 0,
        [string]$PolicyVersion = $null,
        [string]$SafetyClassification = $null,
        [string]$TargetScope = 'client_device',
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive,
        [bool]$SupportsRichAudit = $false,
        [bool]$SupportsPolicyColumns = $false
    )
    if (-not $IsDbActive) { return 0L }
    if ($DeviceId -le 0 -and -not ($SupportsPolicyColumns -and $TargetScope -eq 'monitoring_engine')) {
        return 0L
    }
    $devSql = if ($DeviceId -gt 0) { $DeviceId } else { 'NULL' }
    $incSql = if ($IncidentId -gt 0) { $IncidentId } else { 'NULL' }
    $okSql  = if ($Success) { 'TRUE' } else { 'FALSE' }
    $drySql = if ($IsDryRun) { 'TRUE' } else { 'FALSE' }

    if ($SupportsRichAudit) {
        if ($UpdateLogId -gt 0) {
            $sql = @"
UPDATE remediation_logs
SET status = $(ConvertTo-SqlLiteral $Status),
    success = $okSql,
    execution_result = $(ConvertTo-SqlLiteral $ExecutionResult),
    verification_result = $(ConvertTo-SqlLiteral $VerificationResult),
    failure_reason = $(ConvertTo-SqlLiteral $FailureReason),
    result_message = $(ConvertTo-SqlLiteral $ResultMessage),
    duration_ms = $DurationMs,
    updated_at = NOW()
WHERE id = $UpdateLogId
RETURNING id;
"@
            $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($rows.Count -gt 0) { return [long]$rows[0] }
            return 0L
        }

        if ($SupportsPolicyColumns) {
            $sql = @"
INSERT INTO remediation_logs (
    incident_id, device_id, remediation_id, action_name, target_name,
    status, description, execution_result, verification_result, failure_reason,
    is_dry_run, success, result_message, duration_ms,
    policy_version, safety_classification, target_scope
) VALUES (
    $incSql, $devSql,
    $(ConvertTo-SqlLiteral $RemediationId),
    $(ConvertTo-SqlLiteral $ActionName),
    $(ConvertTo-SqlLiteral $TargetName),
    $(ConvertTo-SqlLiteral $Status),
    $(ConvertTo-SqlLiteral $Description),
    $(ConvertTo-SqlLiteral $ExecutionResult),
    $(ConvertTo-SqlLiteral $VerificationResult),
    $(ConvertTo-SqlLiteral $FailureReason),
    $drySql,
    $okSql,
    $(ConvertTo-SqlLiteral $ResultMessage),
    $DurationMs,
    $(ConvertTo-SqlLiteral $PolicyVersion),
    $(ConvertTo-SqlLiteral $SafetyClassification),
    $(ConvertTo-SqlLiteral $TargetScope)
)
RETURNING id;
"@
        } else {
            $sql = @"
INSERT INTO remediation_logs (
    incident_id, device_id, remediation_id, action_name, target_name,
    status, description, execution_result, verification_result, failure_reason,
    is_dry_run, success, result_message, duration_ms
) VALUES (
    $incSql, $devSql,
    $(ConvertTo-SqlLiteral $RemediationId),
    $(ConvertTo-SqlLiteral $ActionName),
    $(ConvertTo-SqlLiteral $TargetName),
    $(ConvertTo-SqlLiteral $Status),
    $(ConvertTo-SqlLiteral $Description),
    $(ConvertTo-SqlLiteral $ExecutionResult),
    $(ConvertTo-SqlLiteral $VerificationResult),
    $(ConvertTo-SqlLiteral $FailureReason),
    $drySql,
    $okSql,
    $(ConvertTo-SqlLiteral $ResultMessage),
    $DurationMs
)
RETURNING id;
"@
        }
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count -gt 0) { return [long]$rows[0] }
        return 0L
    }

    # Backward-compatible insert for 001_init_monitoring_db.sql schema (without 005 columns)
    if ($UpdateLogId -gt 0) {
        $sql = @"
UPDATE remediation_logs
SET success = $okSql,
    result_message = $(ConvertTo-SqlLiteral $ResultMessage),
    duration_ms = $DurationMs
WHERE id = $UpdateLogId
RETURNING id;
"@
        $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count -gt 0) { return [long]$rows[0] }
        return 0L
    }

    $richSummary = "[$Status] $ResultMessage"
    if ($VerificationResult) { $richSummary += " | Verify: $VerificationResult" }
    if ($FailureReason -and $FailureReason -ne $ResultMessage) { $richSummary += " | Reason: $FailureReason" }

    $sqlCompat = @"
INSERT INTO remediation_logs (
    incident_id, device_id, action_name, target_name, success, result_message, duration_ms
) VALUES (
    $incSql, $devSql,
    $(ConvertTo-SqlLiteral $ActionName),
    $(ConvertTo-SqlLiteral $TargetName),
    $okSql,
    $(ConvertTo-SqlLiteral $richSummary),
    $DurationMs
)
RETURNING id;
"@
    $rowsCompat = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sqlCompat -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($rowsCompat.Count -gt 0) { return [long]$rowsCompat[0] }
    return 0L
}

function Test-ClientSafeCleanupPath {
    param(
        [string]$PolicyId,
        [string]$TargetPath,
        [bool]$AllowTempTestPath = $false
    )
    if ([string]::IsNullOrWhiteSpace($TargetPath)) { return $false }
    if ($TargetPath -match '\.\.|[*?]') { return $false }
    try {
        $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
        $allowedRoot = if ($PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') {
            'C:\ProgramData\Microsoft\Windows\WER\Temp'
        } elseif ($PolicyId -eq 'REM-CLIENT-MON-ARTIFACT-CLEANUP') {
            'C:\ProgramData\ProactiveMonitor\Temp'
        } else { $null }
        if ($allowedRoot -and $full.Equals($allowedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        if ($AllowTempTestPath -and $env:TEMP) {
            $tmpRoot = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
            $prefix = if ($PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 'proactive_test_wer_' } else { 'proactive_test_mon_' }
            if ($full.StartsWith("$tmpRoot\$prefix", [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
    } catch {
        return $false
    }
    return $false
}

function Test-DeviceHasOpenCrashIncident {
    param(
        [long]$DeviceId,
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive
    )
    if (-not $IsDbActive -or $DeviceId -le 0) { return $false }
    $sql = @"
SELECT COUNT(*)
FROM monitoring_incidents
WHERE device_id = $DeviceId
  AND status IN ('open', 'acknowledged')
  AND incident_type IN (
      'unexpected_bsod', 'unexpected_power_loss',
      'precrash_disk_io', 'precrash_memory_low', 'precrash_gpu_hang'
  );
"@
    $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return $false }
    return ([int]$rows[0] -gt 0)
}

function Invoke-ApprovedRemediation {
    param(
        [long]$DeviceId,
        [long]$IncidentId = 0,
        [string]$ComputerName,
        [string]$DeviceType,
        [string]$IncidentType,
        [string]$ServiceName,
        [pscustomobject]$Config,
        [bool]$IsLocal,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$LogFile,
        [bool]$SupportsRichAudit = $false,
        [bool]$SupportsPolicyDb = $false,
        [bool]$SupportsPolicyColumns = $false,
        [pscustomobject]$PolicyRegistry = $null,
        [string]$PolicyFilePath = $null,
        [string]$IpAddress = $null,
        [string]$DbOsName = $null,
        [string]$OsName = $null,
        [string]$OsProductType = $null,
        [string]$OsInstallationType = $null,
        [scriptblock]$TargetServiceProbe = $null,
        [scriptblock]$TargetServiceStart = $null,
        [bool]$AllowTempTestPath = $false
    )

    $remConfig = if ($Config -and $Config.PSObject.Properties['AutoRemediation']) { $Config.AutoRemediation } else { $null }
    $resolvedPolicyId = Resolve-RemediationPolicyId -IncidentType $IncidentType -TargetName $ServiceName
    $spec = Get-ApprovedRemediationSpec -IncidentType $IncidentType -TargetName $ServiceName -DeviceType $DeviceType
    $remId = if ($resolvedPolicyId) { $resolvedPolicyId } elseif ($spec) { $spec.RemediationId } else { 'UNAPPROVED' }
    $actName = if ($spec) { $spec.ActionName } else { 'none' }
    $desc = if ($spec) { $spec.Description } else { "Policy evaluation for $IncidentType/$ServiceName on $DeviceType" }
    $polVersion = '1.0'
    $polClass = 'DISABLED_PENDING_REVIEW'
    $polScope = 'client_device'

    $newResult = {
        param([string]$Status, [bool]$Attempted, [bool]$Success, [string]$ExecRes, [string]$VerifyRes, [string]$FailReason, [int]$DurationMs = 0, [bool]$AuditOk = $true, [long]$LogId = 0L, [string]$ReasonCode = $null)
        return [pscustomobject]@{
            IncidentId           = $IncidentId
            DeviceId             = $DeviceId
            ComputerName         = $ComputerName
            RemediationId        = $remId
            ActionName           = $actName
            TargetName           = $ServiceName
            Description          = $desc
            PolicyVersion        = $polVersion
            SafetyClassification = $polClass
            TargetScope          = $polScope
            Status               = $Status
            ReasonCode           = $ReasonCode
            Attempted            = $Attempted
            Success              = $Success
            ExecutionResult      = $ExecRes
            VerificationResult   = $VerifyRes
            FailureReason        = $FailReason
            Message              = if ($FailReason) { $FailReason } elseif ($VerifyRes) { "$ExecRes | $VerifyRes" } else { $ExecRes }
            IsDryRun             = $IsDryRun
            ExecutedAtUtc        = ([datetime]::UtcNow).ToString('o')
            DurationMs           = $DurationMs
            AuditRecorded        = $AuditOk
            AuditLogId           = $LogId
        }
    }

    $recordOutcome = {
        param([string]$OutcomeStatus, [string]$ReasonCode, [string]$Msg, [string]$ExecText = 'Blocked before execution')
        $lvl = if ($OutcomeStatus -eq 'blocked') { 'WARN' } else { 'INFO' }
        Write-MonitorLog -Level $lvl -LogFile $LogFile -Message "Remediation $($OutcomeStatus.ToUpperInvariant()) [$ReasonCode] $remId on $ComputerName ($ServiceName): $Msg"
        $lid = 0L
        $auditRecorded = $true
        if ($IsDbActive -and -not $IsDryRun -and $DeviceId -gt 0) {
            try {
                $lid = Save-RemediationLog -DeviceId $DeviceId -IncidentId $IncidentId -RemediationId $remId -ActionName $actName `
                    -TargetName $ServiceName -Status $OutcomeStatus -Description $desc -ExecutionResult $ExecText `
                    -VerificationResult 'Not executed' -FailureReason $Msg -IsDryRun $false -Success $false `
                    -ResultMessage $Msg -PolicyVersion $polVersion -SafetyClassification $polClass -TargetScope $polScope `
                    -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit -SupportsPolicyColumns $SupportsPolicyColumns
                if ($lid -le 0) { $auditRecorded = $false }
            } catch {
                $auditRecorded = $false
            }
        }
        return (& $newResult $OutcomeStatus $false $false $ExecText 'Not executed' $Msg 0 $auditRecorded $lid $ReasonCode)
    }

    # 1. Permanent Server Exclusion & Device Classification Gate (runs BEFORE policy/probe/allowlist; cannot be overridden)
    $preSafety = Test-RemediationDeviceSafety -ComputerName $ComputerName -DeviceType $DeviceType -IpAddress $IpAddress `
        -DbOsName $DbOsName -OsName $OsName -ProductType $OsProductType -InstallationType $OsInstallationType `
        -IsLocal $IsLocal -Config $Config -RequireVerifiedClientOs $false
    if (-not $preSafety.Allowed) {
        $polClass = 'PROHIBITED'
        return (& $recordOutcome 'blocked' $preSafety.ReasonCode $preSafety.Reason 'Blocked by permanent server protection gate')
    }

    if ($IsDbActive -and $DeviceId -le 0) {
        return (& $recordOutcome 'blocked' 'invalid_target' 'Blocked: missing target device ID for active database audit' 'Blocked before execution')
    }

    # 2. Hard NeverTouchServices check (hardcoded core infrastructure floor + config list; cannot be bypassed by policy state)
    $coreNeverTouch = @('postgresql-x64-16', 'NTDS', 'DNS', 'ADWS', 'Netlogon')
    $neverTouchList = @($coreNeverTouch)
    if ($remConfig -and $remConfig.PSObject.Properties['NeverTouchServices'] -and $remConfig.NeverTouchServices) {
        $neverTouchList += @($remConfig.NeverTouchServices)
    }
    if ($ServiceName -and ($neverTouchList -contains $ServiceName)) {
        $polClass = 'PROHIBITED'
        return (& $recordOutcome 'blocked' 'never_touch_service' "Blocked: $ServiceName is in NeverTouchServices" 'Blocked before execution')
    }

    # 3. Load & Validate Centralized Policy Registry (fail closed if missing, corrupted, or DB policy query fails)
    if ($null -eq $PolicyRegistry) {
        $PolicyRegistry = Get-RemediationPolicyRegistry -PolicyFilePath $PolicyFilePath -Config $Config -IsDbActive $IsDbActive -SupportsPolicyDb $SupportsPolicyDb
    }
    if (-not $PolicyRegistry -or -not $PolicyRegistry.Valid) {
        $regErr = if ($PolicyRegistry -and $PolicyRegistry.Error) { $PolicyRegistry.Error } else { 'Policy registry unavailable' }
        return (& $recordOutcome 'blocked' 'policy_registry_unavailable' "Blocked: $regErr" 'Blocked before execution')
    }

    if (-not $resolvedPolicyId -or -not $PolicyRegistry.Policies.ContainsKey($resolvedPolicyId)) {
        return (& $newResult 'skipped' $false $false 'Not executed' 'Not applicable' "Skipped: no remediation policy defined for $IncidentType/$ServiceName" 0 $true 0L 'policy_missing')
    }

    $policy = $PolicyRegistry.Policies[$resolvedPolicyId]
    $remId = $policy.PolicyId
    $desc = $policy.Description
    $polVersion = $policy.PolicyVersion
    $polClass = $policy.SafetyClassification
    $polScope = $policy.TargetScope

    if ($policy.TamperBlocked -or $policy.SafetyClassification -eq 'PROHIBITED') {
        return (& $recordOutcome 'blocked' 'policy_prohibited' "Blocked: policy '$($policy.PolicyId)' is permanently PROHIBITED" 'Blocked by policy engine')
    }
    if ($policy.SafetyClassification -eq 'DIAGNOSTIC_ONLY') {
        return (& $newResult 'skipped' $false $false 'Diagnostic only (no mutation)' 'Not applicable' "Diagnostic-only policy '$($policy.PolicyId)': reporting only, zero system modifications" 0 $true 0L 'policy_diagnostic_only')
    }
    if ($policy.SafetyClassification -ne 'APPROVED_AUTONOMOUS' -or -not $policy.Enabled) {
        return (& $newResult 'skipped' $false $false 'Not executed' 'Not applicable' "Skipped: policy '$($policy.PolicyId)' is $($policy.SafetyClassification) (Enabled=$($policy.Enabled))" 0 $true 0L 'policy_disabled')
    }

    # 4. Master config kill-switch check (top-level emergency shutoff)
    if (-not $remConfig -or -not $remConfig.Enabled) {
        return (& $newResult 'skipped' $false $false 'Not executed' 'Not applicable' 'Auto-remediation disabled in global configuration' 0 $true 0L 'config_disabled')
    }

    # 5. Company-wide eligible Windows client check + service allowlist check (no WORKSTATION-01-only restriction)
    if (-not $spec) {
        return (& $newResult 'skipped' $false $false 'Not executed' 'Not applicable' $desc 0 $true 0L 'unapproved_spec')
    }
    $normDeviceType = "$DeviceType".Trim().ToLowerInvariant()
    if ($policy.EligibleDeviceTypes -notcontains $normDeviceType) {
        return (& $recordOutcome 'blocked' 'device_type_not_eligible' "Blocked: device type '$DeviceType' is not eligible for policy '$($policy.PolicyId)'" 'Blocked before execution')
    }

    if ($policy.PolicyId -eq 'REM-SVC-START-ALLOWLIST') {
        $wsAllowlist = if ($remConfig.PSObject.Properties['AllowedWorkstationServices'] -and $remConfig.AllowedWorkstationServices) {
            @($remConfig.AllowedWorkstationServices)
        } else { @() }
        if ($wsAllowlist -notcontains $ServiceName) {
            return (& $recordOutcome 'blocked' 'not_allowlisted' "Blocked: $ServiceName not in AllowedWorkstationServices for $DeviceType" 'Blocked before execution')
        }
    }

    # 6. DB master kill-switch verification (fail-closed if DB cannot confirm eligibility)
    if ($IsDbActive) {
        try {
            $dbEnabled = Get-DbRemediationMasterSwitch -DbConfig $Config.Database -IsDbActive $IsDbActive
            if (-not $dbEnabled) {
                return (& $recordOutcome 'blocked' 'db_disabled' 'Blocked: monitoring_settings.remediation_enabled is not true' 'Blocked before execution')
            }
        } catch {
            return (& $newResult 'blocked' $false $false 'Not executed' 'Not applicable' "Blocked: failed to verify DB remediation_enabled setting ($($_.Exception.Message))" 0 $false 0L 'db_check_failed')
        }
    }

    # 7. Duplicate-execution & cooldown check (evaluated BEFORE remote WinRM probe; fail-closed on DB error)
    $effCooldown = if ($policy.CooldownMinutes -gt 0) { $policy.CooldownMinutes } else { [int]$remConfig.CooldownMinutes }
    $effMaxPerInc = if ($policy.MaxAttemptsPerIncident -gt 0) { $policy.MaxAttemptsPerIncident } else { $spec.MaxPerIncident }
    if ($IsDbActive) {
        try {
            $cd = Test-RemediationCooldown -DeviceId $DeviceId -IncidentId $IncidentId -ServiceName $ServiceName `
                -RemediationId $policy.PolicyId -CooldownMinutes $effCooldown -MaxPerIncident $effMaxPerInc `
                -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit
            if ($cd.Blocked) {
                Write-MonitorLog -Level INFO -LogFile $LogFile -Message "$ComputerName/$ServiceName ($($policy.PolicyId)): $($cd.Reason)"
                $cdCode = if ($cd.Reason -match 'max remediation attempts') { 'max_per_incident' } else { 'cooldown_active' }
                return (& $newResult 'skipped' $false $false 'Not executed' 'Not executed' $cd.Reason 0 $true 0L $cdCode)
            }
        } catch {
            return (& $newResult 'blocked' $false $false 'Not executed' 'Not executed' "Blocked: cooldown/duplicate check failed ($($_.Exception.Message))" 0 $false 0L 'db_check_failed')
        }
    }

    $isArtifactAction = ($spec.ActionName -in @('clean_wer_temp', 'clean_monitor_temp'))
    if ($isArtifactAction) {
        if (-not (Test-ClientSafeCleanupPath -PolicyId $policy.PolicyId -TargetPath $ServiceName -AllowTempTestPath:$AllowTempTestPath)) {
            return (& $recordOutcome 'blocked' 'unapproved_cleanup_path' "Blocked: path '$ServiceName' is outside strict allowlist for '$($policy.PolicyId)'" 'Blocked before execution')
        }
        if ($policy.PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP' -and $IsDbActive) {
            try {
                if (Test-DeviceHasOpenCrashIncident -DeviceId $DeviceId -DbConfig $Config.Database -IsDbActive $IsDbActive) {
                    return (& $recordOutcome 'blocked' 'crash_evidence_protected' "Blocked: open crash/BSOD/hardware incident on $ComputerName preserves diagnostic artifacts" 'Blocked before execution')
                }
            } catch {
                return (& $newResult 'blocked' $false $false 'Not executed' 'Not applicable' "Blocked: failed to verify crash incident state ($($_.Exception.Message))" 0 $false 0L 'db_check_failed')
            }
        }
    }

    # 8. Pre-execution read-only target probe, live OS verification, & safety/ACL pre-checks
    $minArtifactAgeDays = if ($policy.PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 14 } else { 1 }
    $maxArtifactBytes = if ($policy.PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 500MB } else { 100MB }
    $probeFn = if ($TargetServiceProbe) {
        $TargetServiceProbe
    } elseif ($isArtifactAction) {
        {
            param($Comp, $TargetDir, $Local, $Cred, $Cfg, $TimeoutSec)
            $sb = {
                param($dir, $polId, $minDays, $maxBytes, $allowTemp)
                $prodType = 'Unknown'; $instType = 'Unknown'; $osFull = $null
                try { $po = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue; if ($po -and $po.ProductType) { $prodType = "$($po.ProductType)" } } catch {}
                try { $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue; if ($cv -and $cv.InstallationType) { $instType = "$($cv.InstallationType)" }; if ($cv -and $cv.ProductName) { $osFull = "$($cv.ProductName)" } } catch {}
                try { Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue; $ci = New-Object Microsoft.VisualBasic.Devices.ComputerInfo; if ($ci -and $ci.OSFullName) { $osFull = "$($ci.OSFullName)" } } catch {}

                $activeUser = $null
                try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue; if ($cs -and $cs.UserName) { $activeUser = "$($cs.UserName)" } } catch {}

                $activeUpdate = $false
                try {
                    $updProcs = @(Get-Process -Name 'TrustedInstaller','TiWorker','wuauclt' -ErrorAction SilentlyContinue)
                    if ($updProcs.Count -gt 0) { $activeUpdate = $true }
                    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $activeUpdate = $true }
                } catch {}

                $werRunning = $false
                try {
                    $ws = Get-Service -Name 'WerSvc' -ErrorAction SilentlyContinue
                    if ($ws -and $ws.Status -eq 'Running') { $werRunning = $true }
                } catch {}

                $freeBytes = $null
                try { $freeBytes = ([System.IO.DriveInfo]::new('C')).AvailableFreeSpace } catch {}

                $pathValid = $false
                $fullDir = $null
                if (-not [string]::IsNullOrWhiteSpace($dir) -and $dir -notmatch '\.\.|[*?]') {
                    try {
                        $fullDir = [System.IO.Path]::GetFullPath($dir).TrimEnd('\')
                        $expectedRoot = if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 'C:\ProgramData\Microsoft\Windows\WER\Temp' } elseif ($polId -eq 'REM-CLIENT-MON-ARTIFACT-CLEANUP') { 'C:\ProgramData\ProactiveMonitor\Temp' } else { $null }
                        if ($expectedRoot -and $fullDir.Equals($expectedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $pathValid = $true
                        } elseif ($allowTemp -and $env:TEMP) {
                            $tmpBase = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
                            $pfx = if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 'proactive_test_wer_' } else { 'proactive_test_mon_' }
                            if ($fullDir.StartsWith("$tmpBase\$pfx", [System.StringComparison]::OrdinalIgnoreCase)) { $pathValid = $true }
                        }
                    } catch {}
                }
                if (-not $pathValid) {
                    return [pscustomobject]@{
                        Exists=$false; PathRejected=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$activeUpdate; WerSvcRunning=$werRunning
                        ActiveUserSession=([bool]$activeUser); ActiveUserName=$activeUser; CandidateCount=0; CandidateFiles=@(); PresentFiles=@(); TotalCandidateBytes=0L; LockedFilesSkipped=0
                        FreeBytes=$freeBytes; ProductType=$prodType; InstallationType=$instType; OsName=$osFull
                    }
                }

                if (-not (Test-Path -LiteralPath $fullDir)) {
                    return [pscustomobject]@{
                        Exists=$false; PathRejected=$false; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$activeUpdate; WerSvcRunning=$werRunning
                        ActiveUserSession=([bool]$activeUser); ActiveUserName=$activeUser; CandidateCount=0; CandidateFiles=@(); PresentFiles=@(); TotalCandidateBytes=0L; LockedFilesSkipped=0
                        FreeBytes=$freeBytes; ProductType=$prodType; InstallationType=$instType; OsName=$osFull
                    }
                }
                $dItem = Get-Item -LiteralPath $fullDir -Force -ErrorAction SilentlyContinue
                $isReparse = (-not $dItem -or -not $dItem.PSIsContainer -or (($dItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0))
                if ($isReparse) {
                    return [pscustomobject]@{
                        Exists=$true; PathRejected=$false; IsReparsePoint=$true; InsufficientPermission=$false; ActiveUpdate=$activeUpdate; WerSvcRunning=$werRunning
                        ActiveUserSession=([bool]$activeUser); ActiveUserName=$activeUser; CandidateCount=0; CandidateFiles=@(); PresentFiles=@(); TotalCandidateBytes=0L; LockedFilesSkipped=0
                        FreeBytes=$freeBytes; ProductType=$prodType; InstallationType=$instType; OsName=$osFull
                    }
                }

                $cands = @(); $presentFiles = @(); $totalBytes = 0L; $lockedSkipped = 0; $noPerm = $false
                $cutoff = (Get-Date).AddDays(-$minDays)
                $dirPrefix = "$fullDir\"
                try {
                    $files = @(Get-ChildItem -LiteralPath $fullDir -File -Force -ErrorAction Stop)
                    $presentFiles = @($files | ForEach-Object { $_.Name })
                    foreach ($f in $files) {
                        if ($cands.Count -ge 50) { break }
                        if ($f.PSIsContainer -or (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { continue }
                        try {
                            $fFull = [System.IO.Path]::GetFullPath($f.FullName)
                            if (-not $fFull.StartsWith($dirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                        } catch { continue }
                        $nameOk = if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { $f.Name -match '\.tmp$' } else { $f.Name -match '^proactive_.*\.tmp$' }
                        if (-not $nameOk) { continue }
                        if ($f.LastWriteTime -ge $cutoff) { continue }
                        $ownerOk = $false
                        try {
                            $own = (Get-Acl -LiteralPath $f.FullName -ErrorAction Stop).Owner
                            $curId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
                            if ($own -match 'SYSTEM|Administrators|TrustedInstaller|Authenticated Users|Users|svc_itmonitor' -or ($allowTemp -and $curId -and $own -ieq $curId)) { $ownerOk = $true }
                        } catch { $noPerm = $true }
                        if (-not $ownerOk) { continue }
                        $locked = $false
                        try {
                            $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
                            $fs.Close()
                            $fs.Dispose()
                        } catch [System.UnauthorizedAccessException] {
                            $noPerm = $true; $locked = $true
                        } catch {
                            $locked = $true
                        }
                        if ($locked) { $lockedSkipped++; continue }
                        if (($totalBytes + [long]$f.Length) -gt $maxBytes) { continue }
                        $totalBytes += [long]$f.Length
                        $cands += $f.Name
                    }
                } catch [System.UnauthorizedAccessException] {
                    $noPerm = $true
                } catch {}

                return [pscustomobject]@{
                    Exists=$true; PathRejected=$false; IsReparsePoint=$false; InsufficientPermission=$noPerm; ActiveUpdate=$activeUpdate; WerSvcRunning=$werRunning
                    ActiveUserSession=([bool]$activeUser); ActiveUserName=$activeUser; CandidateCount=$cands.Count; CandidateFiles=@($cands); PresentFiles=@($presentFiles)
                    TotalCandidateBytes=$totalBytes; LockedFilesSkipped=$lockedSkipped; FreeBytes=$freeBytes
                    ProductType=$prodType; InstallationType=$instType; OsName=$osFull
                }
            }
            if ($Local) { & $sb $TargetDir $policy.PolicyId $minArtifactAgeDays $maxArtifactBytes $AllowTempTestPath } else {
                $p = @{ ComputerName = $Comp; ScriptBlock = $sb; ArgumentList = @($TargetDir, $policy.PolicyId, $minArtifactAgeDays, $maxArtifactBytes, $AllowTempTestPath); ErrorAction = 'Stop' }
                if ($Cred) { $p['Credential'] = $Cred }
                $openMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOpenTimeoutMs) { [int]$Cfg.Execution.WinRMOpenTimeoutMs } else { 5000 }
                $cfgOpMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOperationTimeoutMs) { [int]$Cfg.Execution.WinRMOperationTimeoutMs } else { 10000 }
                $opMs = if ($TimeoutSec -gt 0) { [math]::Min($cfgOpMs, $TimeoutSec * 1000) } else { $cfgOpMs }
                $p['SessionOption'] = New-PSSessionOption -OpenTimeout $openMs -OperationTimeout $opMs
                Invoke-Command @p
            }
        }
    } else {
        {
            param($Comp, $Svc, $Local, $Cred, $Cfg, $TimeoutSec)
            $sb = {
                param($s)
                $prodType = 'Unknown'
                $instType = 'Unknown'
                $osFull   = $null
                try {
                    $po = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue
                    if ($po -and $po.ProductType) { $prodType = "$($po.ProductType)" }
                } catch {}
                try {
                    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
                    if ($cv -and $cv.InstallationType) { $instType = "$($cv.InstallationType)" }
                    if ($cv -and $cv.ProductName) { $osFull = "$($cv.ProductName)" }
                } catch {}
                try {
                    Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue
                    $ci = New-Object Microsoft.VisualBasic.Devices.ComputerInfo
                    if ($ci -and $ci.OSFullName) { $osFull = "$($ci.OSFullName)" }
                } catch {}

                $hasStartPerm = $null
                try {
                    $sddlLines = @(sc.exe sdshow $s 2>$null | Where-Object { $_ -match '\S' })
                    $sddl = ($sddlLines -join '').Trim()
                    if ($sddl -match '^D:' -or $sddl -match '^O:') {
                        $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
                        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
                        $mySids = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
                        if ($id.User) { $null = $mySids.Add($id.User.Value) }
                        foreach ($g in $id.Groups) { $null = $mySids.Add($g.Value) }
                        $allowedStart = $false
                        $deniedStart = $false
                        foreach ($ace in $sd.DiscretionaryAcl) {
                            $sidVal = $ace.SecurityIdentifier.Value
                            if ($mySids.Contains($sidVal) -and (($ace.AccessMask -band 0x0010) -ne 0)) {
                                if ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessDenied) { $deniedStart = $true }
                                elseif ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed) { $allowedStart = $true }
                            }
                        }
                        $hasStartPerm = ($allowedStart -and -not $deniedStart)
                    }
                } catch {}

                $obj = Get-Service -Name $s -ErrorAction SilentlyContinue
                if (-not $obj) {
                    return [pscustomobject]@{
                        Exists             = $false
                        Status             = 'Missing'
                        StartType          = 'Unknown'
                        ProductType        = $prodType
                        InstallationType   = $instType
                        OsName             = $osFull
                        HasStartPermission = $hasStartPerm
                    }
                }
                $st = if ($obj.PSObject.Properties['StartType']) { $obj.StartType.ToString() } else { 'Unknown' }
                return [pscustomobject]@{
                    Exists             = $true
                    Status             = $obj.Status.ToString()
                    StartType          = $st
                    ProductType        = $prodType
                    InstallationType   = $instType
                    OsName             = $osFull
                    HasStartPermission = $hasStartPerm
                }
            }
            if ($Local) { & $sb $Svc } else {
                $p = @{ ComputerName = $Comp; ScriptBlock = $sb; ArgumentList = $Svc; ErrorAction = 'Stop' }
                if ($Cred) { $p['Credential'] = $Cred }
                $openMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOpenTimeoutMs) { [int]$Cfg.Execution.WinRMOpenTimeoutMs } else { 5000 }
                $cfgOpMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOperationTimeoutMs) { [int]$Cfg.Execution.WinRMOperationTimeoutMs } else { 10000 }
                $opMs = if ($TimeoutSec -gt 0) { [math]::Min($cfgOpMs, $TimeoutSec * 1000) } else { $cfgOpMs }
                $p['SessionOption'] = New-PSSessionOption -OpenTimeout $openMs -OperationTimeout $opMs
                Invoke-Command @p
            }
        }
    }

    $preState = $null
    try {
        $preState = & $probeFn $ComputerName $ServiceName $IsLocal $Credential $Config $policy.TimeoutSeconds
    } catch {
        return (& $recordOutcome 'blocked' 'precheck_probe_failed' "Pre-execution probe failed on ${ComputerName}: $($_.Exception.Message)" 'Pre-check failed')
    }

    if (-not $preState) {
        return (& $recordOutcome 'blocked' 'unknown_device_type' "unknown_device_type: pre-execution probe returned empty state on $ComputerName" 'Pre-check failed')
    }

    # Re-verify live OS classification from probe BEFORE any remediation command can execute
    $liveProdType = if ($preState.PSObject.Properties['ProductType'] -and $preState.ProductType) { "$($preState.ProductType)" } else { $OsProductType }
    $liveInstType = if ($preState.PSObject.Properties['InstallationType'] -and $preState.InstallationType) { "$($preState.InstallationType)" } else { $OsInstallationType }
    $liveOsName   = if ($preState.PSObject.Properties['OsName'] -and $preState.OsName) { "$($preState.OsName)" } else { $OsName }

    $liveSafety = Test-RemediationDeviceSafety -ComputerName $ComputerName -DeviceType $DeviceType -IpAddress $IpAddress `
        -DbOsName $DbOsName -OsName $liveOsName -ProductType $liveProdType -InstallationType $liveInstType `
        -IsLocal $IsLocal -Config $Config -RequireVerifiedClientOs $true
    if (-not $liveSafety.Allowed) {
        return (& $recordOutcome 'blocked' $liveSafety.ReasonCode $liveSafety.Reason 'Blocked by live OS verification')
    }

    if ($isArtifactAction) {
        if ($preState.PSObject.Properties['PathRejected'] -and $preState.PathRejected) {
            return (& $recordOutcome 'blocked' 'unapproved_cleanup_path' "Blocked: path '$ServiceName' on $ComputerName failed target path allowlist validation" 'Blocked before execution')
        }
        if ($preState.PSObject.Properties['IsReparsePoint'] -and $preState.IsReparsePoint) {
            return (& $recordOutcome 'blocked' 'reparse_point_detected' "Blocked: directory '$ServiceName' on $ComputerName is a reparse point/symlink" 'Blocked by symlink protection')
        }
        if ($preState.PSObject.Properties['ActiveUpdate'] -and $preState.ActiveUpdate) {
            return (& $newResult 'skipped' $false $false 'Pre-check: active Windows Update' 'Not executed' "Skipped: active Windows Update/Installer detected on $ComputerName" 0 $true 0L 'active_windows_update')
        }
        if ($policy.PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP' -and $preState.PSObject.Properties['WerSvcRunning'] -and $preState.WerSvcRunning) {
            return (& $newResult 'skipped' $false $false 'Pre-check: WerSvc active' 'Not executed' "Skipped: Windows Error Reporting service is running on $ComputerName" 0 $true 0L 'wersvc_active')
        }
        if ($preState.PSObject.Properties['InsufficientPermission'] -and $preState.InsufficientPermission -and [int]$preState.CandidateCount -le 0) {
            return (& $recordOutcome 'skipped' 'insufficient_permission' "Skipped: service account lacks cleanup permission on '$ServiceName' on $ComputerName (permissions left unchanged)" 'Pre-check: insufficient permission')
        }
        if (-not $preState.Exists -or [int]$preState.CandidateCount -le 0) {
            if ($preState.PSObject.Properties['LockedFilesSkipped'] -and [int]$preState.LockedFilesSkipped -gt 0) {
                return (& $newResult 'skipped' $false $false 'Pre-check: files locked' 'Not executed' "Skipped: $($preState.LockedFilesSkipped) candidate file(s) locked/in-use on $ComputerName" 0 $true 0L 'locked_files_skipped')
            }
            return (& $recordOutcome 'skipped' 'no_eligible_artifacts' "no_eligible_artifacts: no orphaned safe artifacts found in '$ServiceName' on $ComputerName" 'Pre-check: zero eligible artifacts')
        }
        $preCandidates = if ($preState.PSObject.Properties['CandidateFiles'] -and $preState.CandidateFiles) { @($preState.CandidateFiles) } else { @() }
        if ($preCandidates.Count -le 0) {
            return (& $recordOutcome 'skipped' 'no_eligible_artifacts' "no_eligible_artifacts: pre-check returned empty candidate file list in '$ServiceName' on $ComputerName" 'Pre-check: zero eligible artifacts')
        }
    } else {
        if (-not $preState.Exists) {
            return (& $newResult 'skipped' $false $false 'Pre-check: service missing' 'Not executed' "Skipped: service '$ServiceName' not present on $ComputerName" 0 $true 0L 'service_missing')
        }
        if ($preState.StartType -eq 'Disabled') {
            return (& $recordOutcome 'blocked' 'service_disabled' "Blocked: service '$ServiceName' StartType is Disabled on $ComputerName" 'Pre-check: service disabled')
        }
        if ($preState.Status -eq 'Running') {
            return (& $newResult 'skipped' $false $false 'Pre-check: already running' 'Already healthy (Running)' "Skipped: service '$ServiceName' is already Running on $ComputerName" 0 $true 0L 'already_running')
        }
        if ($preState.Status -ne 'Stopped') {
            return (& $newResult 'skipped' $false $false "Pre-check: unexpected state $($preState.Status)" 'Not executed' "Skipped: service '$ServiceName' is in state '$($preState.Status)' (expected Stopped)" 0 $true 0L 'unexpected_service_state')
        }
        if ($preState.PSObject.Properties['HasStartPermission'] -and $preState.HasStartPermission -eq $false) {
            return (& $recordOutcome 'skipped' 'insufficient_permission' "Skipped: service account lacks SERVICE_START permission on '$ServiceName' on $ComputerName (permissions left unchanged)" 'Pre-check: insufficient service permission')
        }
    }

    # 9. Dry-run gate
    if ($IsDryRun) {
        $dryDesc = if ($isArtifactAction) { "DryRun simulated $actName" } else { 'DryRun simulated start_service' }
        $dryVerb = if ($isArtifactAction) { "would clean '$ServiceName' ($($preState.CandidateCount) candidate(s))" } else { "would start '$ServiceName' (PreStatus=$($preState.Status), StartType=$($preState.StartType))" }
        Write-MonitorLog -Level ACTION -LogFile $LogFile -Message "[DryRun] Eligible for $remId : $dryVerb on $ComputerName (ProductType=$liveProdType)"
        $dryLogId = 0L
        $dryAuditOk = $true
        if ($IsDbActive -and $DeviceId -gt 0) {
            try {
                $dryLogId = Save-RemediationLog -DeviceId $DeviceId -IncidentId $IncidentId -RemediationId $remId -ActionName $actName `
                    -TargetName $ServiceName -Status 'dry_run' -Description $desc -ExecutionResult $dryDesc `
                    -VerificationResult 'DryRun skipped live verification' -FailureReason $null -IsDryRun $true -Success $true `
                    -ResultMessage "[DryRun] Eligible for $remId on $ComputerName" -DurationMs 0 `
                    -PolicyVersion $polVersion -SafetyClassification $polClass -TargetScope $polScope `
                    -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit -SupportsPolicyColumns $SupportsPolicyColumns
            } catch {
                $dryAuditOk = $false
            }
        }
        return (& $newResult 'dry_run' $true $true $dryDesc 'DryRun skipped live verification' $null 0 $dryAuditOk $dryLogId 'dry_run')
    }

    # 10. Record 'running' audit lock BEFORE executing (fail closed if audit DB write or unique lock fails)
    $logId = 0L
    if ($IsDbActive) {
        try {
            $logId = Save-RemediationLog -DeviceId $DeviceId -IncidentId $IncidentId -RemediationId $remId -ActionName $actName `
                -TargetName $ServiceName -Status 'running' -Description $desc -ExecutionResult 'Starting remediation' `
                -VerificationResult 'Pending' -FailureReason $null -IsDryRun $false -Success $false `
                -ResultMessage "Running $remId on $ComputerName" -DurationMs 0 `
                -PolicyVersion $polVersion -SafetyClassification $polClass -TargetScope $polScope `
                -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit -SupportsPolicyColumns $SupportsPolicyColumns
            if ($logId -le 0) {
                throw 'INSERT remediation_logs returned no ID'
            }
        } catch {
            $auditErr = "Aborted: failed to record audit start log before remediation ($($_.Exception.Message))"
            Write-MonitorLog -Level ERROR -LogFile $LogFile -Message $auditErr
            return (& $newResult 'failed' $false $false 'Aborted before execution' 'Not executed' $auditErr 0 $false 0L 'audit_lock_failed')
        }
    }

    # 11. Lowest-level pre-execution server protection invariant assertion right before remote execution
    $finalGuard = Test-RemediationDeviceSafety -ComputerName $ComputerName -DeviceType $DeviceType -IpAddress $IpAddress `
        -DbOsName $DbOsName -OsName $liveOsName -ProductType $liveProdType -InstallationType $liveInstType `
        -IsLocal $IsLocal -Config $Config -RequireVerifiedClientOs $true
    if (-not $finalGuard.Allowed) {
        if ($IsDbActive -and $logId -gt 0) {
            try {
                Save-RemediationLog -DeviceId $DeviceId -IncidentId $IncidentId -RemediationId $remId -ActionName $actName `
                    -TargetName $ServiceName -Status 'blocked' -Description $desc -ExecutionResult 'Aborted by final server protection guard' `
                    -VerificationResult 'Not executed' -FailureReason $finalGuard.Reason -IsDryRun $false -Success $false `
                    -ResultMessage $finalGuard.Reason -DurationMs 0 -UpdateLogId $logId `
                    -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit | Out-Null
            } catch {}
        }
        return (& $newResult 'blocked' $false $false 'Aborted before execution' 'Not executed' $finalGuard.Reason 0 $true $logId $finalGuard.ReasonCode)
    }

    if ($isArtifactAction -and $policy.PolicyId -eq 'REM-CLIENT-WER-TEMP-CLEANUP' -and $IsDbActive) {
        $crashAborted = $false
        $crashReason = $null
        try {
            if (Test-DeviceHasOpenCrashIncident -DeviceId $DeviceId -DbConfig $Config.Database -IsDbActive $IsDbActive) {
                $crashAborted = $true
                $crashReason = "Blocked: open crash/BSOD/hardware incident detected on $ComputerName immediately before cleanup"
            }
        } catch {
            $crashAborted = $true
            $crashReason = "Blocked: failed to re-verify crash incident state before cleanup ($($_.Exception.Message))"
        }
        if ($crashAborted) {
            $cCode = if ($crashReason -match 'failed to re-verify') { 'db_check_failed' } else { 'crash_evidence_protected' }
            if ($logId -gt 0) {
                try {
                    Save-RemediationLog -DeviceId $DeviceId -IncidentId $IncidentId -RemediationId $remId -ActionName $actName `
                        -TargetName $ServiceName -Status 'blocked' -Description $desc -ExecutionResult 'Aborted before cleanup execution' `
                        -VerificationResult 'Not executed' -FailureReason $crashReason -IsDryRun $false -Success $false `
                        -ResultMessage $crashReason -DurationMs 0 -UpdateLogId $logId `
                        -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit | Out-Null
                } catch {}
            }
            return (& $newResult 'blocked' $false $false 'Aborted before execution' 'Not executed' $crashReason 0 $true $logId $cCode)
        }
    }

    # 12. Controlled bounded execution
    $candidateListForExec = if ($isArtifactAction -and $preState.PSObject.Properties['CandidateFiles'] -and $preState.CandidateFiles) { @($preState.CandidateFiles) } else { @() }
    $startFn = if ($TargetServiceStart) {
        $TargetServiceStart
    } elseif ($isArtifactAction) {
        {
            param($Comp, $TargetDir, $Local, $Cred, $Cfg, $TimeoutSec, $CandFiles, $MaxBytesCap, $AllowTemp)
            $sb = {
                param($dir, $polId, $minDays, $maxBytes, $allowedNames, $allowTempFlag)
                $pathValid = $false
                $fullDir = $null
                if (-not [string]::IsNullOrWhiteSpace($dir) -and $dir -notmatch '\.\.|[*?]') {
                    try {
                        $fullDir = [System.IO.Path]::GetFullPath($dir).TrimEnd('\')
                        $expectedRoot = if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 'C:\ProgramData\Microsoft\Windows\WER\Temp' } elseif ($polId -eq 'REM-CLIENT-MON-ARTIFACT-CLEANUP') { 'C:\ProgramData\ProactiveMonitor\Temp' } else { $null }
                        if ($expectedRoot -and $fullDir.Equals($expectedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $pathValid = $true
                        } elseif ($allowTempFlag -and $env:TEMP) {
                            $tmpBase = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
                            $pfx = if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { 'proactive_test_wer_' } else { 'proactive_test_mon_' }
                            if ($fullDir.StartsWith("$tmpBase\$pfx", [System.StringComparison]::OrdinalIgnoreCase)) { $pathValid = $true }
                        }
                    } catch {}
                }
                if (-not $pathValid -or -not (Test-Path -LiteralPath $fullDir)) {
                    return [pscustomobject]@{ AbortedReason='unapproved_cleanup_path'; DeletedCount=0; DeletedFiles=@(); FailedCount=0; FailedFiles=@(); BytesFreed=0L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false }
                }
                $dItem = Get-Item -LiteralPath $fullDir -Force -ErrorAction Stop
                if (-not $dItem.PSIsContainer -or (($dItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                    return [pscustomobject]@{ AbortedReason='reparse_point_detected'; DeletedCount=0; DeletedFiles=@(); FailedCount=0; FailedFiles=@(); BytesFreed=0L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false }
                }

                # Immediately re-check Windows Update and WerSvc idle state before touching any file
                $updActiveNow = $false
                try {
                    if (@(Get-Process -Name 'TrustedInstaller','TiWorker','wuauclt' -ErrorAction SilentlyContinue).Count -gt 0) { $updActiveNow = $true }
                    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $updActiveNow = $true }
                } catch {}
                if ($updActiveNow) {
                    return [pscustomobject]@{ AbortedReason='active_windows_update'; DeletedCount=0; DeletedFiles=@(); FailedCount=0; FailedFiles=@(); BytesFreed=0L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false }
                }
                if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') {
                    $werNow = $false
                    try {
                        $wsNow = Get-Service -Name 'WerSvc' -ErrorAction SilentlyContinue
                        if ($wsNow -and $wsNow.Status -eq 'Running') { $werNow = $true }
                    } catch {}
                    if ($werNow) {
                        return [pscustomobject]@{ AbortedReason='wersvc_active'; DeletedCount=0; DeletedFiles=@(); FailedCount=0; FailedFiles=@(); BytesFreed=0L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false }
                    }
                }

                $allowedSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($an in @($allowedNames)) {
                    if ($an) { $null = $allowedSet.Add("$an") }
                }
                if ($allowedSet.Count -eq 0) {
                    return [pscustomobject]@{ AbortedReason=$null; DeletedCount=0; DeletedFiles=@(); FailedCount=0; FailedFiles=@(); BytesFreed=0L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false }
                }

                $cutoff = (Get-Date).AddDays(-$minDays)
                $dirPrefix = "$fullDir\"
                $deleted = @(); $failedFiles = @(); $bytesFreed = 0L; $locked = 0; $ineligible = 0; $noPerm = $false
                $files = @(Get-ChildItem -LiteralPath $fullDir -File -Force -ErrorAction Stop)
                foreach ($f in $files) {
                    if (-not $allowedSet.Contains($f.Name)) { continue }
                    if ($deleted.Count -ge 50) { $ineligible++; continue }
                    if ($f.PSIsContainer -or (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { $ineligible++; continue }
                    try {
                        $fFull = [System.IO.Path]::GetFullPath($f.FullName)
                        if (-not $fFull.StartsWith($dirPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { $ineligible++; continue }
                    } catch { $ineligible++; continue }
                    $nameOk = if ($polId -eq 'REM-CLIENT-WER-TEMP-CLEANUP') { $f.Name -match '\.tmp$' } else { $f.Name -match '^proactive_.*\.tmp$' }
                    if (-not $nameOk -or $f.LastWriteTime -ge $cutoff) { $ineligible++; continue }

                    $ownerOk = $false
                    try {
                        $own = (Get-Acl -LiteralPath $f.FullName -ErrorAction Stop).Owner
                        $curId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
                        if ($own -match 'SYSTEM|Administrators|TrustedInstaller|Authenticated Users|Users|svc_itmonitor' -or ($allowTempFlag -and $curId -and $own -ieq $curId)) { $ownerOk = $true }
                    } catch [System.UnauthorizedAccessException] {
                        $noPerm = $true
                    } catch {
                        $noPerm = $true
                    }
                    if (-not $ownerOk) { $ineligible++; continue }

                    $len = [long]$f.Length
                    if (($bytesFreed + $len) -gt $maxBytes) { $ineligible++; continue }

                    try {
                        $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
                        $fs.Close(); $fs.Dispose()
                    } catch [System.UnauthorizedAccessException] {
                        $noPerm = $true; continue
                    } catch {
                        $locked++; continue
                    }

                    try {
                        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
                        $deleted += $f.Name
                        $bytesFreed += $len
                    } catch [System.UnauthorizedAccessException] {
                        $noPerm = $true
                        $failedFiles += $f.Name
                    } catch {
                        $failedFiles += $f.Name
                    }
                }
                return [pscustomobject]@{
                    AbortedReason=$null; DeletedCount=$deleted.Count; DeletedFiles=@($deleted)
                    FailedCount=$failedFiles.Count; FailedFiles=@($failedFiles)
                    BytesFreed=$bytesFreed; LockedSkipped=$locked; IneligibleSkipped=$ineligible; InsufficientPermission=$noPerm
                }
            }
            if ($Local) { & $sb $TargetDir $policy.PolicyId $minArtifactAgeDays $MaxBytesCap $CandFiles $AllowTemp } else {
                $p = @{ ComputerName = $Comp; ScriptBlock = $sb; ArgumentList = @($TargetDir, $policy.PolicyId, $minArtifactAgeDays, $MaxBytesCap, $CandFiles, $AllowTemp); ErrorAction = 'Stop' }
                if ($Cred) { $p['Credential'] = $Cred }
                $openMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOpenTimeoutMs) { [int]$Cfg.Execution.WinRMOpenTimeoutMs } else { 5000 }
                $cfgOpMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOperationTimeoutMs) { [int]$Cfg.Execution.WinRMOperationTimeoutMs } else { 10000 }
                $opMs = if ($TimeoutSec -gt 0) { [math]::Min($cfgOpMs, $TimeoutSec * 1000) } else { $cfgOpMs }
                $p['SessionOption'] = New-PSSessionOption -OpenTimeout $openMs -OperationTimeout $opMs
                Invoke-Command @p
            }
        }
    } else {
        {
            param($Comp, $Svc, $Local, $Cred, $Cfg, $TimeoutSec)
            $sb = {
                param($s)
                Start-Service -Name $s -ErrorAction Stop
                Start-Sleep -Milliseconds 500
                return 'Start-Service completed'
            }
            if ($Local) { & $sb $Svc } else {
                $p = @{ ComputerName = $Comp; ScriptBlock = $sb; ArgumentList = $Svc; ErrorAction = 'Stop' }
                if ($Cred) { $p['Credential'] = $Cred }
                $openMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOpenTimeoutMs) { [int]$Cfg.Execution.WinRMOpenTimeoutMs } else { 5000 }
                $cfgOpMs = if ($Cfg -and $Cfg.PSObject.Properties['Execution'] -and $Cfg.Execution.WinRMOperationTimeoutMs) { [int]$Cfg.Execution.WinRMOperationTimeoutMs } else { 10000 }
                $opMs = if ($TimeoutSec -gt 0) { [math]::Min($cfgOpMs, $TimeoutSec * 1000) } else { $cfgOpMs }
                $p['SessionOption'] = New-PSSessionOption -OpenTimeout $openMs -OperationTimeout $opMs
                Invoke-Command @p
            }
        }
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $execOk = $false
    $execMsg = ''
    $verifyOk = $false
    $verifyMsg = ''
    $finalStatus = 'failed'
    $failReason = $null
    $reasonCode = 'execution_failed'

    $deletedFiles = @()
    $failedFiles = @()
    $bytesFreed = 0L
    try {
        $execOut = if ($isArtifactAction) {
            & $startFn $ComputerName $ServiceName $IsLocal $Credential $Config $policy.TimeoutSeconds $candidateListForExec $maxArtifactBytes $AllowTempTestPath
        } else {
            & $startFn $ComputerName $ServiceName $IsLocal $Credential $Config $policy.TimeoutSeconds
        }
        if ($isArtifactAction) {
            if ($execOut -and $execOut.PSObject.Properties['DeletedFiles'] -and $execOut.DeletedFiles) {
                $deletedFiles = @($execOut.DeletedFiles)
            }
            if ($execOut -and $execOut.PSObject.Properties['FailedFiles'] -and $execOut.FailedFiles) {
                $failedFiles = @($execOut.FailedFiles)
            }
            if ($execOut -and $execOut.PSObject.Properties['BytesFreed']) {
                $bytesFreed = [long]$execOut.BytesFreed
            }
            $dCount = if ($execOut -and $execOut.PSObject.Properties['DeletedCount']) { [int]$execOut.DeletedCount } else { $deletedFiles.Count }
            $fCount = if ($execOut -and $execOut.PSObject.Properties['FailedCount']) { [int]$execOut.FailedCount } else { $failedFiles.Count }
            $lCount = if ($execOut -and $execOut.PSObject.Properties['LockedSkipped']) { [int]$execOut.LockedSkipped } else { 0 }
            $abReason = if ($execOut -and $execOut.PSObject.Properties['AbortedReason']) { "$($execOut.AbortedReason)" } else { '' }
            $noPermNow = ($execOut -and $execOut.PSObject.Properties['InsufficientPermission'] -and [bool]$execOut.InsufficientPermission)

            if ($abReason) {
                $execOk = $false
                if ($abReason -in @('reparse_point_detected', 'unapproved_cleanup_path')) {
                    $finalStatus = 'blocked'
                    $reasonCode = $abReason
                    $execMsg = "Blocked before deletion ($abReason)"
                    $verifyMsg = 'Not executed'
                    $failReason = "${abReason}: safety check aborted cleanup on $ComputerName"
                } else {
                    $finalStatus = 'skipped'
                    $reasonCode = $abReason
                    $execMsg = "Skipped immediately before deletion ($abReason)"
                    $verifyMsg = 'Not executed'
                    $failReason = "${abReason}: condition changed before deletion on $ComputerName"
                }
            } elseif ($dCount -eq 0) {
                $execOk = $false
                if ($noPermNow) {
                    $execMsg = 'Skipped (insufficient file permission)'
                    $verifyMsg = 'Skipped (insufficient permission)'
                    $finalStatus = 'skipped'
                    $failReason = 'insufficient_permission: access denied deleting artifact'
                    $reasonCode = 'insufficient_permission'
                } elseif ($fCount -gt 0) {
                    $failListStr = ($failedFiles | Select-Object -First 10) -join ', '
                    $execMsg = "Failed deleting $fCount file(s): [$failListStr]"
                    $verifyMsg = 'Skipped (deletion failed)'
                    $finalStatus = 'failed'
                    $failReason = "execution_failed: failed deleting [$failListStr]"
                    $reasonCode = 'execution_failed'
                } elseif ($lCount -gt 0) {
                    $execMsg = "Skipped ($lCount locked file(s))"
                    $verifyMsg = 'Skipped (files locked)'
                    $finalStatus = 'skipped'
                    $failReason = "locked_files_skipped: $lCount file(s) in use"
                    $reasonCode = 'locked_files_skipped'
                } else {
                    $execMsg = 'Skipped (no eligible files remained at execution time)'
                    $verifyMsg = 'Not executed'
                    $finalStatus = 'skipped'
                    $failReason = "no_eligible_artifacts: candidates vanished or became ineligible before deletion on $ComputerName"
                    $reasonCode = 'no_eligible_artifacts'
                }
            } else {
                $execOk = $true
                $fileListStr = if ($deletedFiles.Count -gt 0) { ($deletedFiles | Select-Object -First 10) -join ', ' } else { 'none' }
                $execMsg = "Removed $dCount orphaned file(s) ($bytesFreed bytes): [$fileListStr]"
                if ($fCount -gt 0) {
                    $failListStr = ($failedFiles | Select-Object -First 10) -join ', '
                    $execMsg += "; failed $fCount file(s): [$failListStr]"
                }
                if ($lCount -gt 0) {
                    $execMsg += "; skipped $lCount locked file(s)"
                }
            }
        } else {
            $execOk = $true
            $execMsg = if ($execOut) { "$execOut" } else { 'Start-Service completed' }
        }
    } catch {
        $execOk = $false
        $errMsg = $_.Exception.Message
        if ($errMsg -match '(?i)Access is denied|UnauthorizedAccess|Cannot open .* service') {
            $execMsg = "Skipped (insufficient service permission): $errMsg"
            $verifyMsg = 'Skipped (insufficient permission)'
            $finalStatus = 'skipped'
            $failReason = "insufficient_permission: $errMsg"
            $reasonCode = 'insufficient_permission'
        } else {
            $execMsg = "Execution error: $errMsg"
            $verifyMsg = 'Skipped (execution failed)'
            $finalStatus = 'failed'
            $failReason = $errMsg
            $reasonCode = 'execution_failed'
        }
    }

    # 13. Independent post-execution verification (never infer success from zero-exception execution)
    if ($execOk) {
        try {
            $postState = & $probeFn $ComputerName $ServiceName $IsLocal $Credential $Config $policy.TimeoutSeconds
            if ($isArtifactAction) {
                $postFiles = if ($postState -and $postState.PSObject.Properties['PresentFiles']) {
                    if ($postState.PresentFiles) { @($postState.PresentFiles) } else { @() }
                } elseif ($postState -and $postState.PSObject.Properties['CandidateFiles'] -and $postState.CandidateFiles) {
                    @($postState.CandidateFiles)
                } else { @() }
                $stillPresent = @($deletedFiles | Where-Object { $postFiles -contains $_ })
                if ($postState -and ($postState.Exists -eq $true) -and
                    (-not $postState.PSObject.Properties['PathRejected'] -or -not $postState.PathRejected) -and
                    (-not $postState.PSObject.Properties['InsufficientPermission'] -or -not $postState.InsufficientPermission) -and
                    ($deletedFiles.Count -gt 0) -and ($stillPresent.Count -eq 0)) {
                    if ($failedFiles.Count -gt 0) {
                        $verifyOk = $false
                        $failListStr = ($failedFiles | Select-Object -First 10) -join ', '
                        $verifyMsg = "Partial deletion: verified $($deletedFiles.Count) removed ($bytesFreed bytes), $($failedFiles.Count) failed: [$failListStr]"
                        $finalStatus = 'failed'
                        $failReason = $verifyMsg
                        $reasonCode = 'partial_deletion_failed'
                    } else {
                        $verifyOk = $true
                        $verifyMsg = "Verified: $($deletedFiles.Count) removed artifact(s) absent on disk ($bytesFreed bytes freed)"
                        $finalStatus = 'succeeded'
                        $reasonCode = 'succeeded'
                    }
                } else {
                    $verifyOk = $false
                    $stillStr = if ($stillPresent.Count -gt 0) { ($stillPresent | Select-Object -First 10) -join ', ' } else { 'unknown' }
                    $verifyMsg = "Verification failed: $($stillPresent.Count) selected file(s) still remain in '$ServiceName' [$stillStr]"
                    $finalStatus = 'verification_failed'
                    $failReason = $verifyMsg
                    $reasonCode = 'verification_failed'
                }
            } else {
                $postStatus = if ($postState) { "$($postState.Status)" } else { 'Unknown' }
                if ($postState -and $postState.Exists -and $postStatus -eq 'Running') {
                    $verifyOk = $true
                    $verifyMsg = "Verified: '$ServiceName' Status=$postStatus"
                    $finalStatus = 'succeeded'
                    $reasonCode = 'succeeded'
                } else {
                    $verifyOk = $false
                    $verifyMsg = "Verification failed: '$ServiceName' Status=$postStatus (expected Running)"
                    $finalStatus = 'verification_failed'
                    $failReason = $verifyMsg
                    $reasonCode = 'verification_failed'
                }
            }
        } catch {
            $verifyOk = $false
            $verifyMsg = "Verification probe error: $($_.Exception.Message)"
            $finalStatus = 'verification_failed'
            $failReason = $verifyMsg
            $reasonCode = 'verification_probe_failed'
        }
    }
    $sw.Stop()

    $overallSuccess = ($execOk -and $verifyOk)
    $summaryMsg = "$execMsg; $verifyMsg"
    Write-MonitorLog -Level $(if ($overallSuccess) { 'ACTION' } elseif ($finalStatus -eq 'skipped') { 'WARN' } else { 'ERROR' }) -LogFile $LogFile `
        -Message "Remediation [$finalStatus] $remId on $ComputerName ($ServiceName): $summaryMsg ($($sw.ElapsedMilliseconds) ms)"

    $auditOk = $true
    if ($IsDbActive) {
        try {
            $savedId = Save-RemediationLog -DeviceId $DeviceId -IncidentId $IncidentId -RemediationId $remId -ActionName $actName `
                -TargetName $ServiceName -Status $finalStatus -Description $desc -ExecutionResult $execMsg `
                -VerificationResult $verifyMsg -FailureReason $failReason -IsDryRun $false -Success $overallSuccess `
                -ResultMessage $summaryMsg -DurationMs ([int]$sw.ElapsedMilliseconds) -UpdateLogId $logId `
                -PolicyVersion $polVersion -SafetyClassification $polClass -TargetScope $polScope `
                -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit -SupportsPolicyColumns $SupportsPolicyColumns
            if ($savedId -le 0) { throw 'UPDATE remediation_logs affected 0 rows' }
        } catch {
            $auditOk = $false
            $overallSuccess = $false
            $failReason = "Audit persistence failed after execution ($($_.Exception.Message))"
            $reasonCode = 'audit_update_failed'
            Write-MonitorLog -Level ERROR -LogFile $LogFile -Message "CRITICAL AUDIT FAILURE for $remId on ${ComputerName}: $failReason"
        }
    }

    return (& $newResult $finalStatus $true $overallSuccess $execMsg $verifyMsg $failReason ([int]$sw.ElapsedMilliseconds) $auditOk $logId $reasonCode)
}

function Invoke-MonitoringSelfHealPolicy {
    <#
    .SYNOPSIS
        Executes approved monitoring-internal autonomous self-heal policies (stale locks, cache self-heal, log retention)
        under the centralized Policy Registry with independent verification and audit logging.
        Zero employee or workstation impact.
    #>
    param(
        [ValidateSet(
            'REM-MON-STALE-LOCK-RECOVERY',
            'REM-MON-CACHE-SELFHEAL',
            'REM-MON-LOG-RETENTION-CLEANUP',
            'REM-MON-INCOMPLETE-CYCLE-RECOVERY',
            'REM-MON-STALE-DNS-RECONCILE'
        )]
        [string]$PolicyId,
        [pscustomobject]$PolicyRegistry,
        [pscustomobject]$Config,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [bool]$SupportsRichAudit = $false,
        [bool]$SupportsPolicyColumns = $false,
        [string]$CachePath = $null,
        [string]$CacheState = $null,
        [long]$CurrentRunId = 0L,
        [int]$StaleDnsCount = 0,
        [object[]]$StaleDnsEvents = @(),
        [string]$LogFile = $null
    )
    if (-not $PolicyRegistry -or -not $PolicyRegistry.Valid -or -not $PolicyRegistry.Policies.ContainsKey($PolicyId)) {
        return [pscustomobject]@{ PolicyId = $PolicyId; Status = 'skipped'; ReasonCode = 'policy_unavailable'; Success = $false }
    }
    $pol = $PolicyRegistry.Policies[$PolicyId]
    if ($pol.SafetyClassification -ne 'APPROVED_AUTONOMOUS' -or -not $pol.Enabled) {
        return [pscustomobject]@{ PolicyId = $PolicyId; Status = 'skipped'; ReasonCode = 'policy_disabled'; Success = $false }
    }
    if (-not $Config -or -not $Config.PSObject.Properties['AutoRemediation'] -or -not [bool]$Config.AutoRemediation.Enabled) {
        return [pscustomobject]@{ PolicyId = $PolicyId; Status = 'skipped'; ReasonCode = 'config_disabled'; Success = $false }
    }
    if ($IsDbActive) {
        try {
            if (-not (Get-DbRemediationMasterSwitch -DbConfig $Config.Database -IsDbActive $IsDbActive)) {
                return [pscustomobject]@{ PolicyId = $pol.PolicyId; Status = 'blocked'; ReasonCode = 'db_disabled'; Success = $false; Attempted = $false }
            }
        } catch {
            return [pscustomobject]@{ PolicyId = $pol.PolicyId; Status = 'blocked'; ReasonCode = 'db_check_failed'; Success = $false; Attempted = $false }
        }
    }

    $checkSelfHealCooldown = {
        param([string]$TargetPolId, [int]$DefaultMins)
        $cdMins = if ($pol.CooldownMinutes -gt 0) { [int]$pol.CooldownMinutes } else { $DefaultMins }
        if (-not ($IsDbActive -and $SupportsRichAudit -and $cdMins -gt 0)) {
            return [pscustomobject]@{ Blocked = $false; DbError = $null; CooldownMins = $cdMins }
        }
        try {
            $cdSql = "SELECT COUNT(*) FROM remediation_logs WHERE remediation_id = $(ConvertTo-SqlLiteral $TargetPolId) AND status IN ('succeeded', 'failed', 'verification_failed') AND executed_at >= NOW() - ($cdMins * INTERVAL '1 minute');"
            $cdRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $cdSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($cdRows.Count -eq 0) {
                throw 'Cooldown check query returned zero rows'
            }
            return [pscustomobject]@{ Blocked = ([int]$cdRows[0] -gt 0); DbError = $null; CooldownMins = $cdMins }
        } catch {
            return [pscustomobject]@{ Blocked = $false; DbError = $_.Exception.Message; CooldownMins = $cdMins }
        }
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $acted = $false
    $verified = $false
    $execMsg = 'No trigger condition'
    $verifyMsg = 'Not needed'
    $status = 'skipped'
    $reasonCode = 'no_trigger'
    $failReason = $null

    if ($PolicyId -eq 'REM-MON-STALE-LOCK-RECOVERY' -and $IsDbActive -and $SupportsRichAudit -and -not $IsDryRun) {
        $staleLockChkSql = "SELECT COUNT(*) FROM remediation_logs WHERE status = 'running' AND executed_at < NOW() - (5 * INTERVAL '1 minute');"
        $staleLockChk = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $staleLockChkSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($staleLockChk.Count -gt 0 -and [int]$staleLockChk[0] -gt 0) {
            $cd = & $checkSelfHealCooldown 'REM-MON-STALE-LOCK-RECOVERY' 5
            if ($cd.DbError) {
                $acted = $true; $verified = $false; $status = 'failed'; $reasonCode = 'db_error'
                $execMsg = 'Aborted stale lock recovery: cooldown check failed'
                $verifyMsg = "Database error during cooldown check: $($cd.DbError)"
                $failReason = $verifyMsg
            } elseif ($cd.Blocked) {
                $status = 'skipped'; $reasonCode = 'cooldown_active'
                $execMsg = "Skipped: $($cd.CooldownMins)-min cooldown active for REM-MON-STALE-LOCK-RECOVERY"
                $verifyMsg = 'Not executed'
                Write-MonitorLog -Level INFO -LogFile $LogFile -Message $execMsg
            } else {
                $recovered = Resolve-StaleRemediationLocks -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit -StaleMinutes 5 -LogFile $LogFile
                if ($recovered -gt 0) {
                    $acted = $true
                    $execMsg = "Recovered $recovered stale 'running' lock(s)"
                    $remRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $staleLockChkSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                    $verified = ($remRows.Count -gt 0 -and [int]$remRows[0] -eq 0)
                    $verifyMsg = if ($verified) { 'Verified: 0 stale running locks remain' } else { 'Verification failed: stale running locks still exist' }
                    $status = if ($verified) { 'succeeded' } else { 'verification_failed' }
                    $reasonCode = $status
                    if (-not $verified) { $failReason = $verifyMsg }
                }
            }
        }
    } elseif ($PolicyId -eq 'REM-MON-CACHE-SELFHEAL' -and $CachePath -and -not $IsDryRun) {
        $tmpFile = "$CachePath.tmp"
        $hasStaleTmp = (Test-Path $tmpFile)
        $cacheLeaf = Split-Path $CachePath -Leaf
        if ($cacheLeaf -ieq 'predictive_seen_events.json' -and ($CacheState -eq 'corrupted' -or $hasStaleTmp)) {
            $cd = & $checkSelfHealCooldown 'REM-MON-CACHE-SELFHEAL' 5
            if ($cd.DbError) {
                $acted = $true; $verified = $false; $status = 'failed'; $reasonCode = 'db_error'
                $execMsg = 'Aborted cache self-heal: cooldown check failed'
                $verifyMsg = "Database error during cooldown check: $($cd.DbError)"
                $failReason = $verifyMsg
            } elseif ($cd.Blocked) {
                $status = 'skipped'; $reasonCode = 'cooldown_active'
                $execMsg = "Skipped: $($cd.CooldownMins)-min cooldown active for REM-MON-CACHE-SELFHEAL"
                $verifyMsg = 'Not executed'
                Write-MonitorLog -Level INFO -LogFile $LogFile -Message $execMsg
            } else {
                $acted = $true
                if ($hasStaleTmp) {
                    Remove-Item -Path $tmpFile -Force -ErrorAction SilentlyContinue
                }
                $quarantined = $false
                if ($CacheState -eq 'corrupted') {
                    if (Test-Path $CachePath) {
                        $bakPath = "$CachePath.corrupt.bak"
                        try { Copy-Item -Path $CachePath -Destination $bakPath -Force -ErrorAction SilentlyContinue } catch {}
                        $quarantined = (Test-Path $bakPath)
                    }
                    '{}' | Set-Content -Path $tmpFile -Encoding UTF8 -Force
                    Move-Item -Path $tmpFile -Destination $CachePath -Force
                }
                $execMsg = "Self-healed predictive cache (State=$CacheState, RemovedTmp=$hasStaleTmp, Quarantined=$quarantined)"
                $cacheReadable = $true
                if ($CacheState -eq 'corrupted' -or (Test-Path $CachePath)) {
                    try {
                        $null = (Get-Content -Path $CachePath -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
                    } catch {
                        $cacheReadable = $false
                    }
                }
                $verified = ((-not (Test-Path $tmpFile)) -and $cacheReadable)
                $verifyMsg = if ($verified) { 'Verified: orphaned .tmp cleared, cache JSON valid, and recovery baseline/cutoff armed' } else { 'Verification failed: cache JSON invalid or .tmp still present' }
                $status = if ($verified) { 'succeeded' } else { 'verification_failed' }
                $reasonCode = $status
                if (-not $verified) { $failReason = $verifyMsg }
            }
        }
    } elseif ($PolicyId -eq 'REM-MON-LOG-RETENTION-CLEANUP' -and -not $IsDryRun) {
        $logDir = $Config.Execution.LogDirectory
        $retDays = [int]$Config.Execution.LogRetentionDays
        if (-not (Test-ApprovedMonitorLogDirectory -LogDirectory $logDir)) {
            $sw.Stop()
            Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Self-heal BLOCKED [unapproved_log_directory] $($pol.PolicyId): directory '$logDir' is outside approved monitoring log roots"
            return [pscustomobject]@{ PolicyId = $pol.PolicyId; Status = 'blocked'; ReasonCode = 'unapproved_log_directory'; Success = $false; Attempted = $false }
        }
        $effectiveRet = [math]::Max(7, $retDays)
        if ($logDir -and $retDays -gt 0 -and (Test-Path $logDir)) {
            $cutoff = (Get-Date).AddDays(-$effectiveRet)
            $expired = @(Get-ChildItem -Path $logDir -Filter 'monitor_*.log' -File -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -match '^monitor_\d{8}\.log$' -and
                (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) -and
                $_.LastWriteTime -lt $cutoff
            } | Select-Object -First 100)
            if ($expired.Count -gt 0) {
                $cd = & $checkSelfHealCooldown 'REM-MON-LOG-RETENTION-CLEANUP' 60
                if ($cd.DbError) {
                    $acted = $true; $verified = $false; $status = 'failed'; $reasonCode = 'db_error'
                    $execMsg = 'Aborted log retention cleanup: cooldown check failed'
                    $verifyMsg = "Database error during cooldown check: $($cd.DbError)"
                    $failReason = $verifyMsg
                } elseif ($cd.Blocked) {
                    $status = 'skipped'; $reasonCode = 'cooldown_active'
                    $execMsg = "Skipped: $($cd.CooldownMins)-min cooldown active for REM-MON-LOG-RETENTION-CLEANUP"
                    $verifyMsg = 'Not executed'
                    Write-MonitorLog -Level INFO -LogFile $LogFile -Message $execMsg
                } else {
                    $acted = $true
                    Invoke-LogCleanup -LogDirectory $logDir -RetentionDays $effectiveRet -MaxFiles 100
                    $stillPresent = @($expired | Where-Object { Test-Path -LiteralPath $_.FullName })
                    $verified = ($stillPresent.Count -eq 0)
                    $execMsg = "Pruned $($expired.Count - $stillPresent.Count)/$($expired.Count) expired monitor_*.log file(s) inside '$logDir' (Retention=${effectiveRet}d)"
                    $verifyMsg = if ($verified) { 'Verified: expired monitor_*.log cleanup completed within approved log directory' } else { "Verification failed: $($stillPresent.Count) selected expired monitor log(s) still remain" }
                    $status = if ($verified) { 'succeeded' } else { 'verification_failed' }
                    $reasonCode = $status
                    if (-not $verified) { $failReason = $verifyMsg }
                }
            }
        }
    } elseif ($PolicyId -eq 'REM-MON-INCOMPLETE-CYCLE-RECOVERY' -and $IsDbActive -and -not $IsDryRun) {
        $excludeSql = if ($CurrentRunId -gt 0) { "AND id <> $CurrentRunId" } else { '' }
        $chkSql = "SELECT COUNT(*) FROM monitor_runs WHERE status = 'running' $excludeSql AND started_at < NOW() - (10 * INTERVAL '1 minute');"
        $preCycleChk = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $chkSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($preCycleChk.Count -gt 0 -and [int]$preCycleChk[0] -gt 0) {
            $cd = & $checkSelfHealCooldown 'REM-MON-INCOMPLETE-CYCLE-RECOVERY' 10
            if ($cd.DbError) {
                $acted = $true; $verified = $false; $status = 'failed'; $reasonCode = 'db_error'
                $execMsg = 'Aborted incomplete cycle recovery: cooldown check failed'
                $verifyMsg = "Database error during cooldown check: $($cd.DbError)"
                $failReason = $verifyMsg
            } elseif ($cd.Blocked) {
                $status = 'skipped'; $reasonCode = 'cooldown_active'
                $execMsg = "Skipped: $($cd.CooldownMins)-min cooldown active for REM-MON-INCOMPLETE-CYCLE-RECOVERY"
                $verifyMsg = 'Not executed'
                Write-MonitorLog -Level INFO -LogFile $LogFile -Message $execMsg
            } else {
                $updSql = @"
UPDATE monitor_runs
SET status = 'failed',
    finished_at = NOW(),
    error_message = COALESCE(error_message, 'interrupted: collector process terminated before completing cycle')
WHERE status = 'running'
  $excludeSql
  AND started_at < NOW() - (10 * INTERVAL '1 minute')
RETURNING id;
"@
                $recRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $updSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                if ($recRows.Count -gt 0) {
                    $acted = $true
                    $execMsg = "Recovered $($recRows.Count) incomplete 'monitor_runs' row(s)"
                    $remRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $chkSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                    $verified = ($remRows.Count -gt 0 -and [int]$remRows[0] -eq 0)
                    $verifyMsg = if ($verified) { 'Verified: 0 orphaned running monitor_runs rows remain' } else { 'Verification failed: orphaned monitor_runs rows remain' }
                    $status = if ($verified) { 'succeeded' } else { 'verification_failed' }
                    $reasonCode = $status
                    if (-not $verified) { $failReason = $verifyMsg }
                }
            }
        }
    } elseif ($PolicyId -eq 'REM-MON-STALE-DNS-RECONCILE' -and ($StaleDnsEvents.Count -gt 0 -or $StaleDnsCount -gt 0) -and -not $IsDryRun) {
        $cd = & $checkSelfHealCooldown 'REM-MON-STALE-DNS-RECONCILE' 30
        $cdMins = $cd.CooldownMins
        $cdBlocked = $cd.Blocked
        $cdDbError = $cd.DbError

        if ($cdDbError) {
            $acted = $true
            $verified = $false
            $status = 'failed'
            $reasonCode = 'db_error'
            $execMsg = 'Aborted stale DNS reconciliation: cooldown check failed'
            $verifyMsg = "Database error during cooldown check: $cdDbError"
            $failReason = $verifyMsg
        } elseif ($cdBlocked) {
            $status = 'skipped'
            $reasonCode = 'cooldown_active'
            $execMsg = "Skipped: $cdMins-min cooldown active for REM-MON-STALE-DNS-RECONCILE"
            $verifyMsg = 'Not executed'
        } elseif ($StaleDnsEvents.Count -eq 0) {
            $acted = $true
            $verified = $false
            $status = 'verification_failed'
            $reasonCode = 'verification_failed'
            $execMsg = "Stale DNS count ($StaleDnsCount) provided without PTR/Kerberos identity proof"
            $verifyMsg = 'Verification failed: missing verified device/IP association and DB proof'
            $failReason = $verifyMsg
        } else {
            $acted = $true
            $evErrors = @()
            $unverifiedItems = @()
            $resolvedTotal = 0
            $noChangeCount = 0
            $deviceIds = @()

            foreach ($ev in $StaleDnsEvents) {
                $comp = if ($ev.PSObject.Properties['ComputerName']) { "$($ev.ComputerName)" } else { '' }
                if ($ev.PSObject.Properties['Error'] -and $ev.Error) {
                    $evErrors += "${comp}: $($ev.Error)"
                    continue
                }
                $devId = if ($ev.PSObject.Properties['DeviceId']) { [long]$ev.DeviceId } else { 0L }
                $staleIp = if ($ev.PSObject.Properties['StaleIp']) { "$($ev.StaleIp)" } else { '' }
                $owner = if ($ev.PSObject.Properties['VerifiedOwner']) { "$($ev.VerifiedOwner)" } else { '' }
                $ptrOk = ($ev.PSObject.Properties['PtrVerified'] -and [bool]$ev.PtrVerified)
                $kerbOk = ($ev.PSObject.Properties['KerberosVerified'] -and [bool]$ev.KerberosVerified)
                $metOk = ($ev.PSObject.Properties['MetricsUpdated'] -and [bool]$ev.MetricsUpdated)
                $ownerShort = ($owner -split '\.')[0]
                $compShort = ($comp -split '\.')[0]

                if (-not ($ptrOk -or $kerbOk) -or -not $staleIp -or -not $ownerShort -or ($ownerShort -ieq $compShort) -or -not $metOk) {
                    $unverifiedItems += $comp
                    continue
                }
                if ($devId -gt 0) { $deviceIds += $devId }
                $resCnt = if ($ev.PSObject.Properties['ResolvedCount']) { [int]$ev.ResolvedCount } else { 0 }
                if ($resCnt -gt 0) { $resolvedTotal += $resCnt } else { $noChangeCount++ }
            }

            if ($evErrors.Count -gt 0) {
                $verified = $false
                $status = 'failed'
                $reasonCode = 'db_error'
                $execMsg = "Database error(s) during stale DNS reconciliation on $($evErrors.Count) device(s)"
                $verifyMsg = "Database error: $($evErrors -join '; ')"
                $failReason = $verifyMsg
            } elseif ($unverifiedItems.Count -gt 0) {
                $verified = $false
                $status = 'verification_failed'
                $reasonCode = 'verification_failed'
                $execMsg = "Stale DNS reconciliation lacked identity/update proof for: [$($unverifiedItems -join ', ')]"
                $verifyMsg = 'Verification failed: PTR/Kerberos identity or device metrics update unverified'
                $failReason = $verifyMsg
            } elseif ($IsDbActive -and $deviceIds.Count -gt 0) {
                try {
                    $idList = ($deviceIds | Select-Object -Unique) -join ','
                    $chkSql = "SELECT COUNT(*) FROM monitoring_incidents WHERE device_id IN ($idList) AND incident_type = 'winrm_blocked' AND status = 'open';"
                    $chkRows = @(Invoke-MonitorSql -DbConfig $Config.Database -Sql $chkSql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                    if ($chkRows.Count -eq 0) {
                        throw 'Incident verification query returned zero rows'
                    }
                    $openRemain = [int]$chkRows[0]
                    if ($openRemain -gt 0) {
                        $verified = $false
                        $status = 'verification_failed'
                        $reasonCode = 'verification_failed'
                        $execMsg = "Reconciled $($StaleDnsEvents.Count) stale-DNS device(s), but $openRemain open winrm_blocked alert(s) remain"
                        $verifyMsg = "Verification failed: $openRemain open winrm_blocked incident(s) still exist in PostgreSQL"
                        $failReason = $verifyMsg
                    } else {
                        $verified = $true
                        $status = 'succeeded'
                        $reasonCode = 'succeeded'
                        $execMsg = "Reconciled $($StaleDnsEvents.Count) stale-DNS mismatch(es) without editing AD/DNS ($resolvedTotal alert(s) closed, $noChangeCount already clear)"
                        $verifyMsg = 'Verified: PTR/Kerberos identity checks succeeded, metrics updated, and 0 open winrm_blocked incidents remain'
                    }
                } catch {
                    $verified = $false
                    $status = 'failed'
                    $reasonCode = 'db_error'
                    $execMsg = 'Stale DNS incident verification query failed'
                    $verifyMsg = "Database error verifying winrm_blocked clearance: $($_.Exception.Message)"
                    $failReason = $verifyMsg
                }
            } else {
                $verified = $true
                $status = 'succeeded'
                $reasonCode = 'succeeded'
                $execMsg = "Reconciled $($StaleDnsEvents.Count) stale-DNS mismatch(es) without editing AD/DNS ($resolvedTotal alert(s) closed, $noChangeCount no-change)"
                $verifyMsg = 'Verified: PTR/Kerberos identity checks succeeded (DB inactive)'
            }
        }
    }

    $sw.Stop()
    $auditOk = $true
    if ($acted) {
        $logLvl = if ($verified) { 'ACTION' } elseif ($status -eq 'failed') { 'ERROR' } else { 'WARN' }
        Write-MonitorLog -Level $logLvl -LogFile $LogFile -Message "Self-heal [$status] $($pol.PolicyId): $execMsg; $verifyMsg"
        if ($IsDbActive -and $SupportsPolicyColumns) {
            try {
                $savedId = Save-RemediationLog -DeviceId 0 -IncidentId 0 -RemediationId $pol.PolicyId -ActionName 'monitoring_self_heal' `
                    -TargetName $pol.TargetScope -Status $status -Description $pol.Description -ExecutionResult $execMsg `
                    -VerificationResult $verifyMsg -FailureReason $failReason `
                    -IsDryRun $false -Success $verified -ResultMessage "$execMsg; $verifyMsg" `
                    -DurationMs ([int]$sw.ElapsedMilliseconds) -PolicyVersion $pol.PolicyVersion `
                    -SafetyClassification $pol.SafetyClassification -TargetScope $pol.TargetScope `
                    -DbConfig $Config.Database -IsDbActive $IsDbActive -SupportsRichAudit $SupportsRichAudit -SupportsPolicyColumns $SupportsPolicyColumns
                if ($savedId -le 0) { throw 'INSERT remediation_logs returned no ID' }
            } catch {
                $auditOk = $false
                $verified = $false
                $status = 'failed'
                $reasonCode = 'audit_persistence_failed'
                Write-MonitorLog -Level ERROR -LogFile $LogFile -Message "Self-heal audit persistence failed for $($pol.PolicyId): $($_.Exception.Message)"
            }
        }
    }

    return [pscustomobject]@{
        PolicyId      = $pol.PolicyId
        Status        = $status
        ReasonCode    = $reasonCode
        Success       = $verified
        Attempted     = $acted
        AuditRecorded = $auditOk
    }
}

function Invoke-SafeRemediation {
    param(
        [long]$DeviceId,
        [long]$IncidentId = 0,
        [string]$ComputerName,
        [string]$DeviceType,
        [string]$ServiceName,
        [pscustomobject]$Config,
        [bool]$IsLocal,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$LogFile,
        [bool]$SupportsRichAudit = $false,
        [bool]$SupportsPolicyDb = $false,
        [bool]$SupportsPolicyColumns = $false,
        [pscustomobject]$PolicyRegistry = $null,
        [string]$IpAddress = $null,
        [string]$DbOsName = $null,
        [string]$OsName = $null,
        [string]$OsProductType = $null,
        [string]$OsInstallationType = $null
    )
    $incType = if ($ServiceName -eq 'Spooler' -and $DeviceType -in @('workstation', 'laptop')) { 'spooler_issue' } else { "service_stopped:$ServiceName" }
    return Invoke-ApprovedRemediation -DeviceId $DeviceId -IncidentId $IncidentId -ComputerName $ComputerName `
        -DeviceType $DeviceType -IncidentType $incType -ServiceName $ServiceName -Config $Config `
        -IsLocal $IsLocal -IsDbActive $IsDbActive -IsDryRun $IsDryRun -Credential $Credential -LogFile $LogFile `
        -SupportsRichAudit $SupportsRichAudit -SupportsPolicyDb $SupportsPolicyDb -SupportsPolicyColumns $SupportsPolicyColumns `
        -PolicyRegistry $PolicyRegistry -IpAddress $IpAddress -DbOsName $DbOsName -OsName $OsName `
        -OsProductType $OsProductType -OsInstallationType $OsInstallationType
}

function Get-PredictiveEventCache {
    param(
        [string]$CachePath,
        [datetime]$ReferenceTimeUtc = ([datetime]::UtcNow),
        [int]$RetentionMinutes = 1440,
        [string]$LogFile = $null,
        [hashtable]$CacheInfo = $null
    )
    $cache = @{}
    $status = 'ok'
    if (-not $CachePath -or -not (Test-Path $CachePath)) {
        if ($null -ne $CacheInfo) { $CacheInfo['State'] = 'missing' }
        return $cache
    }

    try {
        $raw = Get-Content -Path $CachePath -Raw -ErrorAction Stop
        if (-not $raw -or -not $raw.Trim()) {
            $status = 'corrupted'
            Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Predictive cache '$CachePath' is empty/zero-byte; switching to safe baseline recovery."
            if ($null -ne $CacheInfo) { $CacheInfo['State'] = $status }
            return $cache
        }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $parsed) {
            $status = 'corrupted'
            Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Predictive cache '$CachePath' parsed to null; switching to safe baseline recovery."
            if ($null -ne $CacheInfo) { $CacheInfo['State'] = $status }
            return $cache
        }

        $cutoffUtc = $ReferenceTimeUtc.ToUniversalTime().AddMinutes(-$RetentionMinutes)
        foreach ($prop in $parsed.PSObject.Properties) {
            try {
                $seenUtc = ([datetime]$prop.Value).ToUniversalTime()
                if ($seenUtc -ge $cutoffUtc) {
                    $cache[$prop.Name] = $seenUtc.ToString('o')
                }
            } catch {}
        }
    } catch {
        $status = 'corrupted'
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message "Predictive cache '$CachePath' is corrupted ($($_.Exception.Message)); switching to safe baseline recovery."
    }

    if ($null -ne $CacheInfo) { $CacheInfo['State'] = $status }
    return $cache
}

function Get-RecentPredictiveIncidentBaselines {
    param(
        [pscustomobject]$DbConfig,
        [bool]$IsDbActive,
        [int]$LookbackMinutes = 15
    )
    $baselines = @{}
    if (-not $IsDbActive) { return $baselines }

    $windowMins = [math]::Max(30, $LookbackMinutes * 2)
    $sql = @"
SELECT
    device_id || '|' || incident_type || '|' || status || '|' ||
    COALESCE(details->>'last_event_at', '') || '|' ||
    COALESCE(details->>'record_id', '') || '|' ||
    TO_CHAR(last_detected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
FROM monitoring_incidents
WHERE incident_type IN (
    'precrash_disk_io', 'precrash_thermal_throttle', 'precrash_memory_low',
    'precrash_gpu_hang', 'unexpected_bsod', 'unexpected_power_loss'
)
  AND last_detected_at >= NOW() - ($windowMins * INTERVAL '1 minute')
ORDER BY last_detected_at DESC;
"@
    $rows = @(Invoke-MonitorSql -DbConfig $DbConfig -Sql $sql -IsDbActive $IsDbActive | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    foreach ($r in $rows) {
        $parts = "$r" -split '\|', 6
        if ($parts.Count -lt 6) { continue }
        $key = "$($parts[0])|$($parts[1])"
        if (-not $baselines.ContainsKey($key)) {
            $lastEvUtc = $null
            $lastDetUtc = $null
            if ($parts[3]) { try { $lastEvUtc = ([datetime]$parts[3]).ToUniversalTime() } catch {} }
            if ($parts[5]) { try { $lastDetUtc = ([datetime]$parts[5]).ToUniversalTime() } catch {} }
            $baselines[$key] = [pscustomobject]@{
                Status            = $parts[2]
                LastEventAtUtc    = $lastEvUtc
                RecordId          = $parts[4]
                LastDetectedAtUtc = $lastDetUtc
            }
        }
    }
    return $baselines
}

function Test-PredictiveEventCoveredByBaseline {
    param(
        [long]$DeviceId,
        [string]$IncidentType,
        [pscustomobject]$EventItem,
        [hashtable]$IncidentBaselines
    )
    if ($null -eq $IncidentBaselines -or $DeviceId -le 0) { return $false }
    $bKey = "$DeviceId|$IncidentType"
    if (-not $IncidentBaselines.ContainsKey($bKey)) { return $false }

    $b = $IncidentBaselines[$bKey]
    if ($b.RecordId -and $null -ne $EventItem.RecordId -and "$($EventItem.RecordId)" -eq "$($b.RecordId)") {
        return $true
    }
    try {
        $evUtc = ([datetime]$EventItem.TimeIso).ToUniversalTime()
        if ($null -ne $b.LastEventAtUtc -and $evUtc -le $b.LastEventAtUtc) {
            return $true
        }
        if ($null -eq $b.LastEventAtUtc -and $b.Status -in @('acknowledged', 'resolved') -and $null -ne $b.LastDetectedAtUtc -and $evUtc -le $b.LastDetectedAtUtc) {
            return $true
        }
    } catch {}
    return $false
}

function Save-PredictiveEventCache {
    param(
        [string]$CachePath,
        [hashtable]$Cache,
        [datetime]$ReferenceTimeUtc = ([datetime]::UtcNow),
        [int]$RetentionMinutes = 1440
    )
    if (-not $CachePath -or $null -eq $Cache) { return }
    $dir = Split-Path $CachePath -Parent
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $cutoffUtc = $ReferenceTimeUtc.ToUniversalTime().AddMinutes(-$RetentionMinutes)
    $pruned = [ordered]@{}
    foreach ($k in $Cache.Keys) {
        try {
            $seenUtc = ([datetime]$Cache[$k]).ToUniversalTime()
            if ($seenUtc -ge $cutoffUtc) {
                $pruned[$k] = $seenUtc.ToString('o')
            }
        } catch {}
    }

    $tmpPath = "$CachePath.tmp"
    $pruned | ConvertTo-Json -Depth 3 -Compress | Set-Content -Path $tmpPath -Encoding UTF8 -Force
    Move-Item -Path $tmpPath -Destination $CachePath -Force
}

function Select-UnseenPredictiveSignals {
    param(
        [object[]]$Signals,
        [long]$DeviceId = 0,
        [string]$ComputerName,
        [hashtable]$SeenEventCache,
        [hashtable]$IncidentBaselines = $null,
        [Nullable[datetime]]$MinEventTimeUtc = $null,
        [datetime]$ReferenceTimeUtc = ([datetime]::UtcNow)
    )
    if (-not $Signals -or $Signals.Count -eq 0) { return @() }

    $nowIso = $ReferenceTimeUtc.ToUniversalTime().ToString('o')
    $hostUpper = if ($ComputerName) { $ComputerName.ToUpperInvariant() } else { 'UNKNOWN' }
    $newSignals = @()

    foreach ($sig in $Signals) {
        $hasEventsProp = ($sig.PSObject.Properties['Events'] -and $null -ne $sig.Events)
        if ($hasEventsProp) {
            $unseenEvents = @()
            $unseenKeys   = @()
            foreach ($evItem in @($sig.Events)) {
                $key = "$($evItem.EventKey)"
                if (-not $key) { continue }
                if ($null -ne $SeenEventCache -and $SeenEventCache.ContainsKey($key)) { continue }

                # Fail-safe cutoff when recovering from a corrupted cache without DB baselines
                if ($null -ne $MinEventTimeUtc) {
                    try {
                        $evUtc = ([datetime]$evItem.TimeIso).ToUniversalTime()
                        if ($evUtc -lt $MinEventTimeUtc.ToUniversalTime()) {
                            if ($null -ne $SeenEventCache) { $SeenEventCache[$key] = $nowIso }
                            continue
                        }
                    } catch {}
                }

                # First-run / recovery DB baseline check (never reopen acknowledged/resolved historical events)
                if (Test-PredictiveEventCoveredByBaseline -DeviceId $DeviceId -IncidentType $sig.Type -EventItem $evItem -IncidentBaselines $IncidentBaselines) {
                    if ($null -ne $SeenEventCache) { $SeenEventCache[$key] = $nowIso }
                    continue
                }

                $unseenEvents += $evItem
                $unseenKeys   += $key
            }
            if ($unseenEvents.Count -gt 0) {
                $latest = $unseenEvents | Sort-Object TimeIso | Select-Object -Last 1
                $newSignals += [pscustomobject]@{
                    Type      = $sig.Type
                    Severity  = $sig.Severity
                    EventId   = $latest.EventId
                    Provider  = $latest.Provider
                    RecordId  = $latest.RecordId
                    TimeIso   = $latest.TimeIso
                    Count     = $unseenEvents.Count
                    SampleMsg = $latest.SampleMsg
                    Events    = $unseenEvents
                    EventKeys = $unseenKeys
                }
            }
        } else {
            $fallbackKey = "$hostUpper|System|$($sig.Provider)|$($sig.EventId)|legacy|$($sig.TimeIso)"
            if ($null -ne $SeenEventCache -and $SeenEventCache.ContainsKey($fallbackKey)) { continue }
            if ($null -ne $MinEventTimeUtc) {
                try {
                    if (([datetime]$sig.TimeIso).ToUniversalTime() -lt $MinEventTimeUtc.ToUniversalTime()) {
                        if ($null -ne $SeenEventCache) { $SeenEventCache[$fallbackKey] = $nowIso }
                        continue
                    }
                } catch {}
            }
            if (Test-PredictiveEventCoveredByBaseline -DeviceId $DeviceId -IncidentType $sig.Type -EventItem $sig -IncidentBaselines $IncidentBaselines) {
                if ($null -ne $SeenEventCache) { $SeenEventCache[$fallbackKey] = $nowIso }
                continue
            }
            $newSignals += [pscustomobject]@{
                Type      = $sig.Type
                Severity  = $sig.Severity
                EventId   = $sig.EventId
                Provider  = $sig.Provider
                RecordId  = if ($sig.PSObject.Properties['RecordId']) { $sig.RecordId } else { $null }
                TimeIso   = $sig.TimeIso
                Count     = if ($sig.PSObject.Properties['Count']) { $sig.Count } else { 1 }
                SampleMsg = $sig.SampleMsg
                EventKeys = @($fallbackKey)
            }
        }
    }

    return $newSignals
}

# Script block executed inside each target (locally or over WinRM)
# Uses .NET ComputerInfo, DriveInfo, Get-Counter, and System.Printing so it works
# cleanly under least-privilege CORP\svc_itmonitor without requiring WMI/Admin rights.
$HealthCheckScriptBlock = {
    param(
        [string[]]$WatchServices,
        [int]$SpoolerStuckMinutes,
        [bool]$EnablePredictive = $true,
        [int]$PredictiveLookbackMinutes = 15,
        [int]$MaxEventsPerHost = 25,
        [bool]$IncludeCrashEvents = $true,
        [datetime]$ReferenceTimeUtc = ([datetime]::UtcNow),
        [scriptblock]$EventReader = $null
    )

    $ramUsedPct = $null
    $osFullName = $null
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
        $ci       = New-Object Microsoft.VisualBasic.Devices.ComputerInfo
        if ($ci.OSFullName) { $osFullName = "$($ci.OSFullName)" }
        $totalRam = [double]$ci.TotalPhysicalMemory
        $availRam = [double]$ci.AvailablePhysicalMemory
        if ($totalRam -gt 0) {
            $ramUsedPct = [math]::Round((($totalRam - $availRam) / $totalRam) * 100, 1)
        }
    } catch {}

    $osProductType = 'Unknown'
    $osInstallationType = 'Unknown'
    try {
        $po = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue
        if ($po -and $po.ProductType) { $osProductType = "$($po.ProductType)" }
    } catch {}
    try {
        $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        if ($cv -and $cv.InstallationType) { $osInstallationType = "$($cv.InstallationType)" }
        if (-not $osFullName -and $cv -and $cv.ProductName) { $osFullName = "$($cv.ProductName)" }
    } catch {}

    $diskUsedPct = $null
    try {
        $cDrive = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.Name -eq 'C:\' -and $_.IsReady } | Select-Object -First 1
        if ($cDrive -and $cDrive.TotalSize -gt 0) {
            $diskUsedPct = [math]::Round((($cDrive.TotalSize - $cDrive.AvailableFreeSpace) / $cDrive.TotalSize) * 100, 1)
        }
    } catch {}

    $cpuPct = $null
    try {
        $cpuSample = (Get-Counter '\Processor(_Total)\% Processor Time' -ErrorAction Stop).CounterSamples | Select-Object -First 1
        if ($cpuSample) {
            $cpuPct = [math]::Round([double]$cpuSample.CookedValue, 1)
        }
    } catch {}

    $spoolerSvc    = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $printJobCount = 0
    $stuckJobCount = 0
    try {
        Add-Type -AssemblyName System.Printing -ErrorAction Stop
        $printServer = New-Object System.Printing.LocalPrintServer
        foreach ($q in $printServer.GetPrintQueues()) {
            try {
                $jobs = @($q.GetPrintJobInfoCollection())
                $printJobCount += $jobs.Count
                foreach ($j in $jobs) {
                    if ($j.TimeJobSubmitted -and ((Get-Date) - $j.TimeJobSubmitted.ToLocalTime()).TotalMinutes -ge $SpoolerStuckMinutes) {
                        $stuckJobCount++
                    }
                }
            } catch {}
        }
    } catch {}

    $stoppedServices = @()
    foreach ($svcName in $WatchServices) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            $stoppedServices += $svcName
        }
    }

    $predictiveSignals = @()
    if ($EnablePredictive) {
        try {
            $eventIds = @(7, 11, 37, 51, 55, 129, 130, 153, 2004, 4101)
            if ($IncludeCrashEvents) { $eventIds += @(41, 1001) }

            $refUtc           = $ReferenceTimeUtc.ToUniversalTime()
            $maxFutureSkewMin = 2
            $windowStartUtc   = $refUtc.AddMinutes(-$PredictiveLookbackMinutes)
            $maxAllowedUtc    = $refUtc.AddMinutes($maxFutureSkewMin)

            $filter = @{
                LogName   = 'System'
                Id        = $eventIds
                StartTime = $windowStartUtc.ToLocalTime()
                EndTime   = $maxAllowedUtc.ToLocalTime()
            }

            $rawEvts = if ($EventReader) {
                @(& $EventReader $filter $MaxEventsPerHost)
            } else {
                @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEventsPerHost -ErrorAction SilentlyContinue)
            }

            $hostKeyPart = $env:COMPUTERNAME.ToUpperInvariant()
            $seenTypes   = @{}
            $seenKeys    = @{}

            foreach ($ev in $rawEvts) {
                if ($null -eq $ev) { continue }

                # Reject missing or unparseable timestamps safely
                if (-not $ev.PSObject.Properties['TimeCreated'] -or $null -eq $ev.TimeCreated) { continue }
                try {
                    $evTimeUtc = ([datetime]$ev.TimeCreated).ToUniversalTime()
                } catch {
                    continue
                }

                # Reject events outside lookback or >2 minutes ahead of collector reference time
                if ($evTimeUtc -lt $windowStartUtc -or $evTimeUtc -gt $maxAllowedUtc) { continue }

                $prov = "$($ev.ProviderName)"
                $eid  = [int]$ev.Id
                $sigType = $null
                $sigSev  = 'warning'

                if (($prov -in @('disk','atapi','storahci','stornvme','iaStorA','iaStorAC','iaStorV','nvme') -and $eid -in @(7, 11, 51, 129, 153)) -or
                    ($prov -eq 'Ntfs' -and $eid -in @(55, 130))) {
                    $sigType = 'precrash_disk_io'
                } elseif ($prov -eq 'Microsoft-Windows-Kernel-Processor-Power' -and $eid -eq 37) {
                    $sigType = 'precrash_thermal_throttle'
                } elseif ($prov -eq 'Microsoft-Windows-Resource-Exhaustion-Detector' -and $eid -eq 2004) {
                    $sigType = 'precrash_memory_low'
                } elseif ($prov -eq 'Display' -and $eid -eq 4101) {
                    $sigType = 'precrash_gpu_hang'
                } elseif ($IncludeCrashEvents -and $prov -in @('Microsoft-Windows-WER-SystemErrorReporting','BugCheck') -and $eid -eq 1001) {
                    $sigType = 'unexpected_bsod'
                    $sigSev  = 'critical'
                } elseif ($IncludeCrashEvents -and $prov -eq 'Microsoft-Windows-Kernel-Power' -and $eid -eq 41) {
                    $sigType = 'unexpected_power_loss'
                }

                if ($sigType) {
                    $firstLine = ("$($ev.Message)" -split "`r?`n")[0]
                    if ($firstLine.Length -gt 220) { $firstLine = $firstLine.Substring(0, 220) }
                    $logName = if ($ev.PSObject.Properties['LogName'] -and $ev.LogName) { "$($ev.LogName)" } else { 'System' }
                    $recId   = if ($ev.PSObject.Properties['RecordId'] -and $null -ne $ev.RecordId) { $ev.RecordId } else { $null }
                    $recPart = if ($null -ne $recId) { "$recId" } else { "norec:$($firstLine.GetHashCode())" }
                    $timeUtcIso = $evTimeUtc.ToString('o')
                    $evKey      = "$hostKeyPart|$logName|$prov|$eid|$recPart|$timeUtcIso"

                    if ($seenKeys.ContainsKey($evKey)) { continue }
                    $seenKeys[$evKey] = $true

                    $evEntry = [pscustomobject]@{
                        EventKey  = $evKey
                        RecordId  = $recId
                        EventId   = $eid
                        Provider  = $prov
                        TimeIso   = $timeUtcIso
                        SampleMsg = $firstLine
                    }

                    if (-not $seenTypes.ContainsKey($sigType)) {
                        $seenTypes[$sigType] = [pscustomobject]@{
                            Type      = $sigType
                            Severity  = $sigSev
                            EventId   = $eid
                            Provider  = $prov
                            RecordId  = $recId
                            TimeIso   = $timeUtcIso
                            Count     = 1
                            SampleMsg = $firstLine
                            Events    = @($evEntry)
                        }
                    } else {
                        $seenTypes[$sigType].Count++
                        $seenTypes[$sigType].Events += $evEntry
                    }
                }
            }
            $predictiveSignals = @($seenTypes.Values)
        } catch {}
    }

    $wuPendingReboot = $false
    $wuActiveInstall = $false
    $wuSvcStatus = 'Unknown'
    $tiSvcStatus = 'Unknown'
    try {
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $wuPendingReboot = $true }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $wuPendingReboot = $true }
    } catch {}
    try {
        $updProcs = @(Get-Process -Name 'TrustedInstaller','TiWorker','wuauclt' -ErrorAction SilentlyContinue)
        if ($updProcs.Count -gt 0) { $wuActiveInstall = $true }
    } catch {}
    try {
        $wuS = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
        if ($wuS) { $wuSvcStatus = $wuS.Status.ToString() }
        $tiS = Get-Service -Name 'TrustedInstaller' -ErrorAction SilentlyContinue
        if ($tiS) { $tiSvcStatus = $tiS.Status.ToString() }
    } catch {}

    $clientUtc = [datetime]::UtcNow
    $clockSkewSec = [math]::Round(($clientUtc - $ReferenceTimeUtc.ToUniversalTime()).TotalSeconds, 1)

    [pscustomobject]@{
        ComputerName           = $env:COMPUTERNAME
        OsName                 = $osFullName
        ProductType            = $osProductType
        InstallationType       = $osInstallationType
        CpuPct                 = $cpuPct
        RamUsedPct             = $ramUsedPct
        CDiskUsedPct           = $diskUsedPct
        SpoolerStatus          = if ($spoolerSvc) { $spoolerSvc.Status.ToString() } else { 'Missing' }
        PrintJobCount          = $printJobCount
        StuckPrintJobs         = $stuckJobCount
        StoppedServices        = $stoppedServices
        PredictiveSignals      = $predictiveSignals
        WuPendingReboot        = $wuPendingReboot
        WuActiveInstall        = $wuActiveInstall
        WuServiceStatus        = $wuSvcStatus
        TrustedInstallerStatus = $tiSvcStatus
        ClockSkewSeconds       = $clockSkewSec
        ClientUtcIso           = $clientUtc.ToString('o')
    }
}

function Evaluate-HealthMetrics {
    param(
        [long]$DeviceId,
        [pscustomobject]$Metrics,
        [string]$DeviceType,
        [string]$Department,
        [string[]]$WatchServices,
        [bool]$PingOk = $true,
        [pscustomobject]$Config,
        [bool]$IsLocal,
        [bool]$IsDbActive,
        [bool]$IsDryRun,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$LogFile,
        [hashtable]$SeenEventCache = $null,
        [hashtable]$IncidentBaselines = $null,
        [Nullable[datetime]]$MinEventTimeUtc = $null,
        [datetime]$ReferenceTimeUtc = ([datetime]::UtcNow),
        [bool]$SupportsRichAudit = $false,
        [bool]$SupportsPolicyDb = $false,
        [bool]$SupportsPolicyColumns = $false,
        [pscustomobject]$PolicyRegistry = $null,
        [string]$IpAddress = $null,
        [string]$DbOsName = $null,
        [bool]$SupportsNotifyOutbox = $false,
        [hashtable]$MemorySustainedStore = $null,
        [hashtable]$MemoryNotifyStore = $null
    )

    $liveOsName   = if ($Metrics.PSObject.Properties['OsName'] -and $Metrics.OsName) { "$($Metrics.OsName)" } else { $null }
    $liveProdType = if ($Metrics.PSObject.Properties['ProductType'] -and $Metrics.ProductType) { "$($Metrics.ProductType)" } else { $null }
    $liveInstType = if ($Metrics.PSObject.Properties['InstallationType'] -and $Metrics.InstallationType) { "$($Metrics.InstallationType)" } else { $null }
    $isServerRole = ($DeviceType -in @('server', 'dc'))
    $notifSettings = Get-N8nNotificationSettings -Config $Config
    $canEnqueueNotify = ($SupportsNotifyOutbox -or ($null -ne $MemoryNotifyStore))

    Write-MonitorLog -Level INFO -LogFile $LogFile -Message ("{0}: CPU={1}% RAM={2}% C:={3}% Spooler={4} StuckJobs={5} Stopped=[{6}]" -f `
        $Metrics.ComputerName, $Metrics.CpuPct, $Metrics.RamUsedPct, $Metrics.CDiskUsedPct, `
        $Metrics.SpoolerStatus, $Metrics.StuckPrintJobs, ($Metrics.StoppedServices -join ','))

    $deviceStatus = 'healthy'

    # 1. Disk C: check (never auto-resolve if metric is null)
    if ($null -ne $Metrics.CDiskUsedPct) {
        if ($Metrics.CDiskUsedPct -ge $Config.Thresholds.DiskWarnPercent) {
            $sev = if ($Metrics.CDiskUsedPct -ge $Config.Thresholds.DiskCritPercent) { 'critical' } else { 'warning' }
            if ($sev -eq 'critical' -or $deviceStatus -eq 'healthy') { $deviceStatus = $sev }
            $diskIncId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                -IncidentType 'disk_high' -Severity $sev `
                -Summary "C: drive is at $($Metrics.CDiskUsedPct)% capacity." `
                -Details @{ c_disk_used_pct = $Metrics.CDiskUsedPct } `
                -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile
            if ($DeviceType -in @('workstation', 'laptop')) {
                $werRes = Invoke-ApprovedRemediation -DeviceId $DeviceId -IncidentId ([long]$diskIncId) -ComputerName $Metrics.ComputerName `
                    -DeviceType $DeviceType -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' `
                    -Config $Config -IsLocal $IsLocal -IsDbActive $IsDbActive -IsDryRun $IsDryRun `
                    -Credential $Credential -LogFile $LogFile `
                    -SupportsRichAudit $SupportsRichAudit -SupportsPolicyDb $SupportsPolicyDb -SupportsPolicyColumns $SupportsPolicyColumns `
                    -PolicyRegistry $PolicyRegistry -IpAddress $IpAddress -DbOsName $DbOsName `
                    -OsName $liveOsName -OsProductType $liveProdType -OsInstallationType $liveInstType
                if ($werRes -and $werRes.SafetyClassification -eq 'APPROVED_AUTONOMOUS' -and $werRes.Status -in @('succeeded', 'failed', 'verification_failed')) {
                    Invoke-RemediationFailureNotification -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                        -PolicyId $werRes.RemediationId -RemediationStatus $werRes.Status -FailureReason $werRes.FailureReason `
                        -SafetyClassification $werRes.SafetyClassification -SupportsNotifyOutbox $SupportsNotifyOutbox `
                        -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore
                }
                $artRes = Invoke-ApprovedRemediation -DeviceId $DeviceId -IncidentId ([long]$diskIncId) -ComputerName $Metrics.ComputerName `
                    -DeviceType $DeviceType -IncidentType 'client_mon_artifact' -ServiceName 'C:\ProgramData\ProactiveMonitor\Temp' `
                    -Config $Config -IsLocal $IsLocal -IsDbActive $IsDbActive -IsDryRun $IsDryRun `
                    -Credential $Credential -LogFile $LogFile `
                    -SupportsRichAudit $SupportsRichAudit -SupportsPolicyDb $SupportsPolicyDb -SupportsPolicyColumns $SupportsPolicyColumns `
                    -PolicyRegistry $PolicyRegistry -IpAddress $IpAddress -DbOsName $DbOsName `
                    -OsName $liveOsName -OsProductType $liveProdType -OsInstallationType $liveInstType
                if ($artRes -and $artRes.SafetyClassification -eq 'APPROVED_AUTONOMOUS' -and $artRes.Status -in @('succeeded', 'failed', 'verification_failed')) {
                    Invoke-RemediationFailureNotification -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                        -PolicyId $artRes.RemediationId -RemediationStatus $artRes.Status -FailureReason $artRes.FailureReason `
                        -SafetyClassification $artRes.SafetyClassification -SupportsNotifyOutbox $SupportsNotifyOutbox `
                        -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore
                }
            }
        } else {
            Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'disk_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        }
        if ($isServerRole -and $canEnqueueNotify) {
            $diskWin = Update-SustainedServerMetricWindow -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -DeviceType $DeviceType `
                -MetricName 'c_disk_used_pct' -MetricValue $Metrics.CDiskUsedPct -ObservedAtUtc $ReferenceTimeUtc `
                -HighThreshold $notifSettings.ServerDiskSustainedCritPct -SustainedMinutes $notifSettings.ServerPerfSustainedMinutes `
                -RecoveryThreshold ([math]::Max(80.0, $notifSettings.ServerDiskSustainedCritPct - 5.0)) -RecoveryMinutes $notifSettings.ServerPerfRecoveryMinutes `
                -MaxGapMinutes $notifSettings.SustainedMaxGapMinutes -MinConsecutiveSamples $notifSettings.MinConsecutiveSamples `
                -MemoryStore $MemorySustainedStore -DbConfig $Config.Database -IsDbActive $IsDbActive
            if ($diskWin.ShouldAlert) {
                $dIncId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'disk_high' -Severity 'critical' `
                    -Summary "Server C: drive sustained at $($Metrics.CDiskUsedPct)% (>= $($notifSettings.ServerDiskSustainedCritPct)% for $($diskWin.ElapsedMinutes) min)." `
                    -Details @{ c_disk_used_pct = $Metrics.CDiskUsedPct; threshold = $notifSettings.ServerDiskSustainedCritPct; sustained_minutes = $diskWin.ElapsedMinutes } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile
                Enqueue-CriticalNotification -DeviceId $DeviceId -IncidentId $dIncId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType 'disk_high' -Category 'server_disk_sustained' -Severity 'critical' `
                    -IncidentTitle 'Disk Capacity Critical Degradation' `
                    -Description "The server C: drive usage has remained at or above $($notifSettings.ServerDiskSustainedCritPct)% for $($diskWin.ElapsedMinutes) consecutive minutes." `
                    -MetricName 'Disk (C:)' -CurrentValue $Metrics.CDiskUsedPct -ThresholdValue $notifSettings.ServerDiskSustainedCritPct `
                    -DurationMinutes $diskWin.ElapsedMinutes -DetectedAtIso ($diskWin.BreachStartedAtUtc.ToString('o')) `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            } elseif ($diskWin.ShouldRecover) {
                Enqueue-RecoveryNotification -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType 'disk_high' -Category 'server_disk_sustained' -IncidentTitle 'Disk Capacity Restored' `
                    -MetricName 'Disk (C:)' -RecoveredValue $Metrics.CDiskUsedPct -ThresholdValue $notifSettings.ServerDiskSustainedCritPct `
                    -RecoveredAtIso ($diskWin.RecoveredAtUtc.ToString('o')) `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            }
        }
    } else {
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message "$($Metrics.ComputerName): C: disk metric unavailable (null); skipping disk threshold evaluation."
    }

    # 2. CPU check (never auto-resolve if metric is null; servers use sustained window + hysteresis recovery)
    if ($null -ne $Metrics.CpuPct) {
        if ($isServerRole -and $canEnqueueNotify) {
            $cpuWin = Update-SustainedServerMetricWindow -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -DeviceType $DeviceType `
                -MetricName 'cpu_pct' -MetricValue $Metrics.CpuPct -ObservedAtUtc $ReferenceTimeUtc `
                -HighThreshold $notifSettings.ServerCpuCritPercent -SustainedMinutes $notifSettings.ServerPerfSustainedMinutes `
                -RecoveryThreshold $notifSettings.ServerPerfRecoveryPercent -RecoveryMinutes $notifSettings.ServerPerfRecoveryMinutes `
                -MaxGapMinutes $notifSettings.SustainedMaxGapMinutes -MinConsecutiveSamples $notifSettings.MinConsecutiveSamples `
                -MemoryStore $MemorySustainedStore -DbConfig $Config.Database -IsDbActive $IsDbActive

            if ($cpuWin.ShouldAlert) {
                $deviceStatus = 'critical'
                $cpuIncId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'cpu_high' -Severity 'critical' `
                    -Summary "Server CPU usage sustained at $($Metrics.CpuPct)% (>= $($notifSettings.ServerCpuCritPercent)% for $($cpuWin.ElapsedMinutes) min)." `
                    -Details @{ cpu_pct = $Metrics.CpuPct; peak_cpu_pct = $cpuWin.PeakValue; threshold = $notifSettings.ServerCpuCritPercent; sustained_minutes = $cpuWin.ElapsedMinutes } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile
                Enqueue-CriticalNotification -DeviceId $DeviceId -IncidentId $cpuIncId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType 'cpu_high' -Category 'server_cpu_sustained' -Severity 'critical' `
                    -IncidentTitle 'CPU Performance Degradation' `
                    -Description "The server CPU usage has remained above the configured critical threshold ($($notifSettings.ServerCpuCritPercent)%) for $($notifSettings.ServerPerfSustainedMinutes) consecutive minutes." `
                    -MetricName 'CPU' -CurrentValue $Metrics.CpuPct -ThresholdValue $notifSettings.ServerCpuCritPercent `
                    -DurationMinutes $cpuWin.ElapsedMinutes -DetectedAtIso ($cpuWin.BreachStartedAtUtc.ToString('o')) `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            } elseif ($cpuWin.State -in @('active', 'recovering')) {
                $deviceStatus = 'critical'
                Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'cpu_high' -Severity 'critical' `
                    -Summary "Server CPU usage is $($Metrics.CpuPct)% (awaiting sustained recovery < $($notifSettings.ServerPerfRecoveryPercent)% for $($notifSettings.ServerPerfRecoveryMinutes) min)." `
                    -Details @{ cpu_pct = $Metrics.CpuPct; state = $cpuWin.State } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } elseif ($cpuWin.ShouldRecover) {
                $resMeta = @{}
                Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'cpu_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -OutMeta $resMeta | Out-Null
                Enqueue-RecoveryNotification -DeviceId $DeviceId -IncidentId ([long]$resMeta['IncidentId']) -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType 'cpu_high' -Category 'server_cpu_sustained' -IncidentTitle 'CPU Performance Restored' `
                    -MetricName 'CPU' -RecoveredValue $Metrics.CpuPct -ThresholdValue $notifSettings.ServerCpuCritPercent `
                    -RecoveredAtIso ($cpuWin.RecoveredAtUtc.ToString('o')) `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            } elseif ($Metrics.CpuPct -ge $Config.Thresholds.CpuWarnPercent) {
                if ($deviceStatus -eq 'healthy') { $deviceStatus = 'warning' }
                Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'cpu_high' -Severity 'warning' `
                    -Summary "CPU usage is $($Metrics.CpuPct)%." `
                    -Details @{ cpu_pct = $Metrics.CpuPct } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } else {
                Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'cpu_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            }
        } elseif ($Metrics.CpuPct -ge $Config.Thresholds.CpuWarnPercent) {
            if ($deviceStatus -eq 'healthy') { $deviceStatus = 'warning' }
            Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                -IncidentType 'cpu_high' -Severity 'warning' `
                -Summary "CPU usage is $($Metrics.CpuPct)%." `
                -Details @{ cpu_pct = $Metrics.CpuPct } `
                -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        } else {
            Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'cpu_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        }
    } else {
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message "$($Metrics.ComputerName): CPU metric unavailable (null); skipping CPU threshold evaluation."
    }

    # 3. RAM check (never auto-resolve if metric is null; servers use sustained window + hysteresis recovery)
    if ($null -ne $Metrics.RamUsedPct) {
        if ($isServerRole -and $canEnqueueNotify) {
            $ramWin = Update-SustainedServerMetricWindow -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -DeviceType $DeviceType `
                -MetricName 'ram_used_pct' -MetricValue $Metrics.RamUsedPct -ObservedAtUtc $ReferenceTimeUtc `
                -HighThreshold $notifSettings.ServerRamCritPercent -SustainedMinutes $notifSettings.ServerPerfSustainedMinutes `
                -RecoveryThreshold $notifSettings.ServerPerfRecoveryPercent -RecoveryMinutes $notifSettings.ServerPerfRecoveryMinutes `
                -MaxGapMinutes $notifSettings.SustainedMaxGapMinutes -MinConsecutiveSamples $notifSettings.MinConsecutiveSamples `
                -MemoryStore $MemorySustainedStore -DbConfig $Config.Database -IsDbActive $IsDbActive

            if ($ramWin.ShouldAlert) {
                $deviceStatus = 'critical'
                $ramIncId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'ram_high' -Severity 'critical' `
                    -Summary "Server RAM usage sustained at $($Metrics.RamUsedPct)% (>= $($notifSettings.ServerRamCritPercent)% for $($ramWin.ElapsedMinutes) min)." `
                    -Details @{ ram_used_pct = $Metrics.RamUsedPct; peak_ram_pct = $ramWin.PeakValue; threshold = $notifSettings.ServerRamCritPercent; sustained_minutes = $ramWin.ElapsedMinutes } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile
                Enqueue-CriticalNotification -DeviceId $DeviceId -IncidentId $ramIncId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType 'ram_high' -Category 'server_ram_sustained' -Severity 'critical' `
                    -IncidentTitle 'RAM Performance Degradation' `
                    -Description "The server RAM usage has remained above the configured critical threshold ($($notifSettings.ServerRamCritPercent)%) for $($notifSettings.ServerPerfSustainedMinutes) consecutive minutes." `
                    -MetricName 'RAM' -CurrentValue $Metrics.RamUsedPct -ThresholdValue $notifSettings.ServerRamCritPercent `
                    -DurationMinutes $ramWin.ElapsedMinutes -DetectedAtIso ($ramWin.BreachStartedAtUtc.ToString('o')) `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            } elseif ($ramWin.State -in @('active', 'recovering')) {
                $deviceStatus = 'critical'
                Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'ram_high' -Severity 'critical' `
                    -Summary "Server RAM usage is $($Metrics.RamUsedPct)% (awaiting sustained recovery < $($notifSettings.ServerPerfRecoveryPercent)% for $($notifSettings.ServerPerfRecoveryMinutes) min)." `
                    -Details @{ ram_used_pct = $Metrics.RamUsedPct; state = $ramWin.State } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } elseif ($ramWin.ShouldRecover) {
                $resMeta = @{}
                Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'ram_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -OutMeta $resMeta | Out-Null
                Enqueue-RecoveryNotification -DeviceId $DeviceId -IncidentId ([long]$resMeta['IncidentId']) -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType 'ram_high' -Category 'server_ram_sustained' -IncidentTitle 'RAM Performance Restored' `
                    -MetricName 'RAM' -RecoveredValue $Metrics.RamUsedPct -ThresholdValue $notifSettings.ServerRamCritPercent `
                    -RecoveredAtIso ($ramWin.RecoveredAtUtc.ToString('o')) `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            } elseif ($Metrics.RamUsedPct -ge $Config.Thresholds.RamWarnPercent) {
                if ($deviceStatus -eq 'healthy') { $deviceStatus = 'warning' }
                Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'ram_high' -Severity 'warning' `
                    -Summary "RAM usage is $($Metrics.RamUsedPct)%." `
                    -Details @{ ram_used_pct = $Metrics.RamUsedPct } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } else {
                Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'ram_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            }
        } elseif ($Metrics.RamUsedPct -ge $Config.Thresholds.RamWarnPercent) {
            if ($deviceStatus -eq 'healthy') { $deviceStatus = 'warning' }
            Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                -IncidentType 'ram_high' -Severity 'warning' `
                -Summary "RAM usage is $($Metrics.RamUsedPct)%." `
                -Details @{ ram_used_pct = $Metrics.RamUsedPct } `
                -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        } else {
            Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'ram_high' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        }
    } else {
        Write-MonitorLog -Level WARN -LogFile $LogFile -Message "$($Metrics.ComputerName): RAM metric unavailable (null); skipping RAM threshold evaluation."
    }

    # 4. Watched services (e.g., postgresql-x64-16, WinRM, Spooler on MON-SERVER)
    foreach ($svcName in $WatchServices) {
        $incType = "service_stopped:$svcName"
        if ($Metrics.StoppedServices -contains $svcName) {
            $sev = if ($DeviceType -in @('server', 'dc')) { 'critical' } else { 'warning' }
            if ($sev -eq 'critical' -or $deviceStatus -eq 'healthy') { $deviceStatus = $sev }
            $svcMeta = @{}
            $incId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                -IncidentType $incType -Severity $sev `
                -Summary "Service $svcName is stopped on $($Metrics.ComputerName)." `
                -Details @{ service = $svcName } `
                -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -OutMeta $svcMeta

            if ($isServerRole -and $canEnqueueNotify -and [int]$svcMeta['OccurrenceCount'] -ge $notifSettings.ConfirmServiceStoppedCycles) {
                Enqueue-CriticalNotification -DeviceId $DeviceId -IncidentId $incId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType $incType -Category 'server_service_stopped' -Severity 'critical' `
                    -IncidentTitle "Critical Server Service Stopped ($svcName)" `
                    -Description "Watched service '$svcName' is stopped on $($Metrics.ComputerName) across $($svcMeta['OccurrenceCount']) consecutive checks." `
                    -MetricName "Service: $svcName" -CurrentValue 'Stopped' -ThresholdValue 'Running' `
                    -DetectedAtIso $svcMeta['FirstDetectedAt'] `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            }

            Invoke-ApprovedRemediation -DeviceId $DeviceId -IncidentId $incId -ComputerName $Metrics.ComputerName `
                -DeviceType $DeviceType -IncidentType $incType -ServiceName $svcName -Config $Config -IsLocal $IsLocal `
                -IsDbActive $IsDbActive -IsDryRun $IsDryRun -Credential $Credential -LogFile $LogFile `
                -SupportsRichAudit $SupportsRichAudit -SupportsPolicyDb $SupportsPolicyDb -SupportsPolicyColumns $SupportsPolicyColumns `
                -PolicyRegistry $PolicyRegistry -IpAddress $IpAddress -DbOsName $DbOsName `
                -OsName $liveOsName -OsProductType $liveProdType -OsInstallationType $liveInstType | Out-Null
        } else {
            $resMeta = @{}
            $resolvedCnt = Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType $incType -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -OutMeta $resMeta
            if ($isServerRole -and $canEnqueueNotify -and $resolvedCnt -gt 0) {
                Enqueue-RecoveryNotification -DeviceId $DeviceId -IncidentId ([long]$resMeta['IncidentId']) -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                    -IncidentType $incType -Category 'server_service_stopped' -IncidentTitle "Critical Server Service Restored ($svcName)" `
                    -MetricName "Service: $svcName" -RecoveredValue 'Running' -ThresholdValue 'Running' `
                    -RecoveredAtIso $resMeta['ResolvedAt'] `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
            }
        }
    }

    # 5. Workstation / Laptop Print Spooler & stuck queue check
    if ($DeviceType -in @('workstation', 'laptop')) {
        if ($Metrics.SpoolerStatus -ne 'Running' -or $Metrics.StuckPrintJobs -gt 0) {
            if ($deviceStatus -eq 'healthy') { $deviceStatus = 'warning' }
            $incId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                -IncidentType 'spooler_issue' -Severity 'warning' `
                -Summary "Spooler=$($Metrics.SpoolerStatus), StuckJobs=$($Metrics.StuckPrintJobs) on $($Metrics.ComputerName)." `
                -Details @{ spooler = $Metrics.SpoolerStatus; stuck_jobs = $Metrics.StuckPrintJobs } `
                -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile

            # Only eligible for auto-start when Spooler itself is Stopped (never blindly restart on active stuck jobs)
            if ($Metrics.SpoolerStatus -eq 'Stopped') {
                $spRes = Invoke-ApprovedRemediation -DeviceId $DeviceId -IncidentId $incId -ComputerName $Metrics.ComputerName `
                    -DeviceType $DeviceType -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $Config -IsLocal $IsLocal `
                    -IsDbActive $IsDbActive -IsDryRun $IsDryRun -Credential $Credential -LogFile $LogFile `
                    -SupportsRichAudit $SupportsRichAudit -SupportsPolicyDb $SupportsPolicyDb -SupportsPolicyColumns $SupportsPolicyColumns `
                    -PolicyRegistry $PolicyRegistry -IpAddress $IpAddress -DbOsName $DbOsName `
                    -OsName $liveOsName -OsProductType $liveProdType -OsInstallationType $liveInstType
                if ($spRes -and $spRes.SafetyClassification -eq 'APPROVED_AUTONOMOUS' -and $spRes.Status -in @('succeeded', 'failed', 'verification_failed')) {
                    Invoke-RemediationFailureNotification -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                        -PolicyId $spRes.RemediationId -RemediationStatus $spRes.Status -FailureReason $spRes.FailureReason `
                        -SafetyClassification $spRes.SafetyClassification -SupportsNotifyOutbox $SupportsNotifyOutbox `
                        -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore
                }
            }
        } else {
            Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'spooler_issue' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
        }
    }

    # 5b. Read-only Windows Update cache/pending reboot diagnostics (DIAG-WU-CACHE-HEALTH; zero WU/service mutation)
    if ($DeviceType -in @('workstation', 'laptop') -and $Metrics.PSObject.Properties['WuPendingReboot']) {
        $wuPend = [bool]$Metrics.WuPendingReboot
        $wuAct  = ($Metrics.PSObject.Properties['WuActiveInstall'] -and [bool]$Metrics.WuActiveInstall)
        $wuSvc  = if ($Metrics.PSObject.Properties['WuServiceStatus']) { "$($Metrics.WuServiceStatus)" } else { 'Unknown' }
        $tiSvc  = if ($Metrics.PSObject.Properties['TrustedInstallerStatus']) { "$($Metrics.TrustedInstallerStatus)" } else { 'Unknown' }
        $isDiskHighNow = ($null -ne $Metrics.CDiskUsedPct -and $Metrics.CDiskUsedPct -ge $Config.Thresholds.DiskWarnPercent)
        $forceWuInc = ($Metrics.PSObject.Properties['EmitWuDiagnosticIncident'] -and [bool]$Metrics.EmitWuDiagnosticIncident)
        if ($wuPend -or $wuAct) {
            Write-MonitorLog -Level INFO -LogFile $LogFile -Message "$($Metrics.ComputerName): [DIAG-WU-CACHE-HEALTH] PendingReboot=$wuPend ActiveInstaller=$wuAct wuauserv=$wuSvc TrustedInstaller=$tiSvc"
            if ($isDiskHighNow -or $forceWuInc) {
                try {
                    Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                        -IncidentType 'wu_cache_health' -Severity 'info' `
                        -Summary "Windows Update diagnostic: PendingReboot=$wuPend, ActiveInstaller=$wuAct, wuauserv=$wuSvc." `
                        -Details @{ pending_reboot = $wuPend; active_installer = $wuAct; wuauserv = $wuSvc; trusted_installer = $tiSvc } `
                        -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
                } catch {
                    Write-MonitorLog -Level WARN -LogFile $LogFile -Message "$($Metrics.ComputerName): Failed to record DIAG-WU-CACHE-HEALTH incident: $($_.Exception.Message)"
                }
            }
        } elseif ($isDiskHighNow -or $forceWuInc) {
            try {
                Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'wu_cache_health' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } catch {}
        }
    }

    # 5c. Read-only Time synchronization skew diagnostics (DIAG-TIME-SYNC-SKEW; >120s threshold, zero clock/W32Time mutation)
    $isLiveRefClock = ([math]::Abs(([datetime]::UtcNow - $ReferenceTimeUtc.ToUniversalTime()).TotalMinutes) -le 15)
    if ($isLiveRefClock -and $DeviceType -in @('workstation', 'laptop') -and $Metrics.PSObject.Properties['ClockSkewSeconds'] -and $null -ne $Metrics.ClockSkewSeconds) {
        $skewVal = [double]$Metrics.ClockSkewSeconds
        $absSkew = [math]::Abs($skewVal)
        if ($absSkew -gt 120) {
            if ($deviceStatus -eq 'healthy') { $deviceStatus = 'warning' }
            $cliIso = if ($Metrics.PSObject.Properties['ClientUtcIso']) { "$($Metrics.ClientUtcIso)" } else { $null }
            try {
                Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType 'time_sync_skew' -Severity 'warning' `
                    -Summary "System clock skew is ${skewVal}s (> 120s threshold) vs collector UTC." `
                    -Details @{ skew_seconds = $skewVal; threshold_seconds = 120; client_utc = $cliIso; collector_utc = $ReferenceTimeUtc.ToUniversalTime().ToString('o') } `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } catch {
                Write-MonitorLog -Level WARN -LogFile $LogFile -Message "$($Metrics.ComputerName): Failed to record DIAG-TIME-SYNC-SKEW incident: $($_.Exception.Message)"
            }
        } else {
            try {
                Resolve-Incident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department -IncidentType 'time_sync_skew' -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile | Out-Null
            } catch {}
        }
    }

    # 6. Pre-crash & unexpected crash System Event Log signals (commit to cache ONLY after DB persistence succeeds)
    if ($Metrics.PSObject.Properties['PredictiveSignals'] -and $Metrics.PredictiveSignals) {
        $unseenSignals = Select-UnseenPredictiveSignals -Signals $Metrics.PredictiveSignals `
            -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -SeenEventCache $SeenEventCache `
            -IncidentBaselines $IncidentBaselines -MinEventTimeUtc $MinEventTimeUtc -ReferenceTimeUtc $ReferenceTimeUtc

        $commitNowIso = $ReferenceTimeUtc.ToUniversalTime().ToString('o')
        foreach ($sig in $unseenSignals) {
            if ($sig.Severity -eq 'critical' -or $deviceStatus -eq 'healthy') { $deviceStatus = $sig.Severity }
            $sigSummary = "[$($sig.Provider) ID $($sig.EventId)] $($sig.SampleMsg)"
            $det = @{
                event_id        = $sig.EventId
                provider        = $sig.Provider
                count_in_window = $sig.Count
                last_event_at   = $sig.TimeIso
            }
            if ($sig.PSObject.Properties['RecordId'] -and $null -ne $sig.RecordId) {
                $det['record_id'] = $sig.RecordId
            }
            Write-MonitorLog -Level WARN -LogFile $LogFile -Message "$($Metrics.ComputerName): Predictive/Crash signal '$($sig.Type)' (x$($sig.Count)) -> $sigSummary"
            try {
                $predIncId = Open-OrUpdateIncident -DeviceId $DeviceId -ComputerName $Metrics.ComputerName -Department $Department `
                    -IncidentType $sig.Type -Severity $sig.Severity `
                    -Summary $sigSummary `
                    -Details $det `
                    -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile

                if ($isServerRole -and $canEnqueueNotify -and $sig.Severity -eq 'critical') {
                    Enqueue-CriticalNotification -DeviceId $DeviceId -IncidentId $predIncId -ComputerName $Metrics.ComputerName -IpAddress $IpAddress -DeviceType $DeviceType `
                        -IncidentType $sig.Type -Category 'server_predictive_critical' -Severity 'critical' `
                        -IncidentTitle "Critical Server System Event ($($sig.Type))" `
                        -Description $sigSummary `
                        -Config $Config -IsDbActive $IsDbActive -IsDryRun $IsDryRun -LogFile $LogFile -MemoryNotifyStore $MemoryNotifyStore | Out-Null
                }

                if ($null -ne $SeenEventCache -and $sig.PSObject.Properties['EventKeys']) {
                    foreach ($k in @($sig.EventKeys)) {
                        if ($k) { $SeenEventCache[$k] = $commitNowIso }
                    }
                }
            } catch {
                $script:TargetErrors++
                Write-MonitorLog -Level ERROR -LogFile $LogFile -Message "$($Metrics.ComputerName): Failed to record predictive incident '$($sig.Type)' (left uncommitted for retry): $($_.Exception.Message)"
            }
        }
    }

    Save-DeviceMetrics -DeviceId $DeviceId -LastStatus $deviceStatus -PingOk $PingOk -WinRmOk $true `
        -CpuPct $Metrics.CpuPct -RamUsedPct $Metrics.RamUsedPct -DiskUsedPct $Metrics.CDiskUsedPct `
        -SpoolerStatus $Metrics.SpoolerStatus -PrintJobCount $Metrics.PrintJobCount `
        -ServiceIssues $Metrics.StoppedServices -DbConfig $Config.Database -IsDbActive $IsDbActive `
        -VerifiedIpAddress $(if (-not $IsLocal) { $IpAddress } else { $null }) | Out-Null
}

function Test-ApprovedMonitorLogDirectory {
    param([string]$LogDirectory)
    if ([string]::IsNullOrWhiteSpace($LogDirectory) -or -not (Test-Path -LiteralPath $LogDirectory)) {
        return $false
    }
    try {
        $item = Get-Item -LiteralPath $LogDirectory -Force -ErrorAction Stop
        if (-not $item.PSIsContainer) { return $false }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $fullDir = [System.IO.Path]::GetFullPath($item.FullName).TrimEnd('\')

        $approvedRoots = @()
        if ($PSScriptRoot) {
            $approvedRoots += [System.IO.Path]::GetFullPath((Join-Path (Split-Path $PSScriptRoot -Parent) 'logs')).TrimEnd('\')
        }
        $approvedRoots += 'C:\ProactiveMonitor\logs'
        foreach ($ar in $approvedRoots) {
            if ($fullDir.Equals($ar, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
        if ($env:TEMP) {
            $tmpBase = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
            if ($fullDir.StartsWith("$tmpBase\proactive_", [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
    } catch {
        return $false
    }
    return $false
}

function Invoke-LogCleanup {
    param(
        [string]$LogDirectory,
        [int]$RetentionDays,
        [int]$MaxFiles = 100
    )
    if (-not $LogDirectory -or $RetentionDays -lt 7 -or -not (Test-ApprovedMonitorLogDirectory -LogDirectory $LogDirectory)) { return }
    $cutoff = (Get-Date).AddDays(-$RetentionDays)
    Get-ChildItem -Path $LogDirectory -Filter 'monitor_*.log' -File -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -match '^monitor_\d{8}\.log$' -and
            (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) -and
            $_.LastWriteTime -lt $cutoff
        } |
        Select-Object -First $MaxFiles |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

# --- Main Execution ---
if ($MyInvocation.InvocationName -ne '.') {
$defaultLogDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'logs'
$logFile = if (-not $DryRun) {
    if (-not (Test-Path $defaultLogDir)) {
        New-Item -ItemType Directory -Path $defaultLogDir -Force | Out-Null
    }
    Join-Path $defaultLogDir ("monitor_{0}.log" -f (Get-Date -Format 'yyyyMMdd'))
} else { $null }

$mutexName     = 'Global\ProactiveITMonitorMutex'
$createdNew    = $false
$mutex         = New-Object System.Threading.Mutex($false, $mutexName, [ref]$createdNew)
$mutexAcquired = $false

try {
    try {
        $mutexAcquired = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $mutexAcquired = $true
        Write-MonitorLog -Level WARN -LogFile $logFile -Message 'Acquired abandoned Proactive Monitor mutex from a prior terminated run.'
    }

    if (-not $mutexAcquired) {
        $skipMsg = 'Another Proactive Monitor execution is already in progress; skipping overlapping run.'
        Write-MonitorLog -Level WARN -LogFile $logFile -Message $skipMsg
        Write-MonitorEventLog -Message $skipMsg -EntryType Warning -EventId 2010
        exit 0
    }

    $runSw       = [System.Diagnostics.Stopwatch]::StartNew()
    $runId       = 0L
    $runStatus   = 'success'
    $runError    = $null
    $config      = $null
    $isDryRun    = [bool]$DryRun
    $isDbActive  = $false
    $exitCode    = 0

    try {
        if (-not (Test-Path $ConfigPath)) {
            throw "Config file not found: $ConfigPath"
        }
        $config     = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
        $isDryRun   = [bool]($DryRun -or $config.Execution.DryRun)
        $isDbActive = [bool]($config.Database.Enabled -and -not $isDryRun)

        if ($isDryRun) {
            $logFile = $null
        } elseif ($config.Execution.LogDirectory) {
            if (-not (Test-Path $config.Execution.LogDirectory)) {
                New-Item -ItemType Directory -Path $config.Execution.LogDirectory -Force | Out-Null
            }
            $logFile = Join-Path $config.Execution.LogDirectory ("monitor_{0}.log" -f (Get-Date -Format 'yyyyMMdd'))
        }

        $pingTimeoutMs = if ($config.Execution.PSObject.Properties['PingTimeoutMs'] -and $config.Execution.PingTimeoutMs) { [int]$config.Execution.PingTimeoutMs } else { 1000 }
        $shiftActive   = Test-IsShiftActive -ScheduleConfig $config.Schedule
        $notifSettings = Get-N8nNotificationSettings -Config $config
        $cacheDir      = if ($config.Execution.LogDirectory) { $config.Execution.LogDirectory } else { $defaultLogDir }
        $dbHealthStatePath = Join-Path $cacheDir 'db_health_state.json'
        Write-MonitorLog -Level INFO -LogFile $logFile -Message "Starting Proactive Monitor (Config=$(Split-Path $ConfigPath -Leaf), DryRun=$isDryRun, DbActive=$isDbActive, ShiftActive=$shiftActive)"

        if ($isDbActive) {
            try {
                $runId = Start-MonitorRun -DbConfig $config.Database -IsDbActive $isDbActive
                Update-LocalDbHealthFallbackState -DbHealthy $true -StatePath $dbHealthStatePath -Config $config -IsDryRun $isDryRun -LogFile $logFile | Out-Null
            } catch {
                $dbErr = "Database startup failure: $($_.Exception.Message)"
                Write-MonitorEventLog -Message $dbErr -EntryType Error -EventId 2003
                Update-LocalDbHealthFallbackState -DbHealthy $false -ErrorMessage $_.Exception.Message -StatePath $dbHealthStatePath -Config $config -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                throw
            }
        }

        # Load targets from PilotTargets (when DB is inactive) or monitored_devices table (when DB is active)
        $targets = @(
            $config.PilotTargets | ForEach-Object {
                [pscustomobject]@{
                    DeviceId     = 0L
                    ComputerName = $_.ComputerName
                    DeviceType   = $_.DeviceType
                    Department   = $_.Department
                    ShiftAware   = [bool]$_.ShiftAware
                    OsName       = if ($_.PSObject.Properties['OsName']) { $_.OsName } else { $null }
                    IpAddress    = if ($_.PSObject.Properties['IpAddress']) { $_.IpAddress } else { $null }
                }
            }
        )
        if ($isDbActive) {
            $rows = @(Invoke-MonitorSql -DbConfig $config.Database -IsDbActive $isDbActive -Sql "SELECT id || '|' || computer_name || '|' || COALESCE(device_type,'') || '|' || COALESCE(department,'') || '|' || shift_aware || '|' || COALESCE(os_name,'') || '|' || COALESCE(HOST(ip_address),'') FROM monitored_devices WHERE is_enabled = TRUE ORDER BY id;" | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
            if ($rows.Count -gt 0) {
                $targets = @(
                    foreach ($r in $rows) {
                        $parts = "$r" -split '\|', 7
                        [pscustomobject]@{
                            DeviceId     = [long]$parts[0]
                            ComputerName = $parts[1]
                            DeviceType   = $parts[2]
                            Department   = $parts[3]
                            ShiftAware   = ($parts[4] -in @('t', 'true'))
                            OsName       = if ($parts.Count -ge 6 -and $parts[5]) { $parts[5] } else { $null }
                            IpAddress    = if ($parts.Count -ge 7 -and $parts[6]) { $parts[6] } else { $null }
                        }
                    }
                )
            }
        }

        $localName = $env:COMPUTERNAME
        $remoteWinRmTargets = @()

        $predCfg = if ($config.PSObject.Properties['PredictiveChecks']) { $config.PredictiveChecks } else { $null }
        $predEnabled = if ($predCfg -and $predCfg.PSObject.Properties['Enabled']) { [bool]$predCfg.Enabled } else { $true }
        $predLookback = if ($predCfg -and $predCfg.PSObject.Properties['LookbackMinutes'] -and $predCfg.LookbackMinutes) { [int]$predCfg.LookbackMinutes } else { 15 }
        $predMaxEvents = if ($predCfg -and $predCfg.PSObject.Properties['MaxEventsPerHost'] -and $predCfg.MaxEventsPerHost) { [int]$predCfg.MaxEventsPerHost } else { 25 }
        $predIncludeCrash = if ($predCfg -and $predCfg.PSObject.Properties['IncludeCrashEvents']) { [bool]$predCfg.IncludeCrashEvents } else { $true }
        $collectorNowUtc = (Get-Date).ToUniversalTime()
        $dedupeRetentionMin = [math]::Max(1440, $predLookback * 4)
        $cacheDir = if ($config.Execution.LogDirectory) { $config.Execution.LogDirectory } else { $defaultLogDir }
        $seenCachePath = Join-Path $cacheDir 'predictive_seen_events.json'
        $cacheInfo = @{}
        $seenEventCache = Get-PredictiveEventCache -CachePath $seenCachePath -ReferenceTimeUtc $collectorNowUtc -RetentionMinutes $dedupeRetentionMin -LogFile $logFile -CacheInfo $cacheInfo
        $cacheState = "$($cacheInfo['State'])"
        $supportsRichAudit = Test-RemediationAuditSchema -DbConfig $config.Database -IsDbActive $isDbActive
        $supportsPolicyDb = Test-RemediationPolicySchema -DbConfig $config.Database -IsDbActive $isDbActive
        $supportsPolicyLogCols = Test-RemediationPolicyLogColumns -DbConfig $config.Database -IsDbActive $isDbActive
        $supportsNotifyOutbox = Test-NotificationOutboxSchema -DbConfig $config.Database -IsDbActive $isDbActive
        $policyFilePath = Join-Path (Split-Path $ConfigPath -Parent) 'remediation.policies.json'
        $policyRegistry = Get-RemediationPolicyRegistry -PolicyFilePath $policyFilePath -Config $config -IsDbActive $isDbActive -SupportsPolicyDb $supportsPolicyDb
        if (-not $policyRegistry.Valid) {
            Write-MonitorLog -Level WARN -LogFile $logFile -Message "Policy registry unavailable (fail-closed for remediation; monitoring continues): $($policyRegistry.Error)"
        }

        if ($policyRegistry.Valid) {
            try {
                $sh1 = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-LOCK-RECOVERY' -PolicyRegistry $policyRegistry -Config $config `
                    -IsDbActive $isDbActive -IsDryRun $isDryRun -SupportsRichAudit $supportsRichAudit -SupportsPolicyColumns $supportsPolicyLogCols -LogFile $logFile
                $sh2 = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-CACHE-SELFHEAL' -PolicyRegistry $policyRegistry -Config $config `
                    -IsDbActive $isDbActive -IsDryRun $isDryRun -SupportsRichAudit $supportsRichAudit -SupportsPolicyColumns $supportsPolicyLogCols -CachePath $seenCachePath -CacheState $cacheState -LogFile $logFile
                $sh3 = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-INCOMPLETE-CYCLE-RECOVERY' -PolicyRegistry $policyRegistry -Config $config `
                    -IsDbActive $isDbActive -IsDryRun $isDryRun -SupportsRichAudit $supportsRichAudit -SupportsPolicyColumns $supportsPolicyLogCols -CurrentRunId $runId -LogFile $logFile
                foreach ($shRes in @($sh1, $sh2, $sh3)) {
                    if ($shRes -and $shRes.Attempted -and $shRes.Status -in @('succeeded', 'failed', 'verification_failed')) {
                        Invoke-RemediationFailureNotification -DeviceId 0L -ComputerName $localName -IpAddress $config.Environment.MonitoringServerIP `
                            -DeviceType 'server' -PolicyId $shRes.PolicyId -RemediationStatus $shRes.Status -FailureReason $shRes.ReasonCode `
                            -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $supportsNotifyOutbox `
                            -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile
                    }
                }
            } catch {
                Write-MonitorLog -Level WARN -LogFile $logFile -Message "Monitoring self-heal policy check warning: $($_.Exception.Message)"
            }
        } elseif ($isDbActive -and $supportsRichAudit) {
            try {
                Resolve-StaleRemediationLocks -DbConfig $config.Database -IsDbActive $isDbActive -SupportsRichAudit $supportsRichAudit -StaleMinutes 5 -LogFile $logFile | Out-Null
            } catch {
                Write-MonitorLog -Level WARN -LogFile $logFile -Message "Failed to check stale remediation locks: $($_.Exception.Message)"
            }
        }

        $incidentBaselines = $null
        $minEventTimeUtc = $null
        if ($cacheState -in @('missing', 'corrupted')) {
            if ($isDbActive) {
                try {
                    $incidentBaselines = Get-RecentPredictiveIncidentBaselines -DbConfig $config.Database -IsDbActive $isDbActive -LookbackMinutes $predLookback
                } catch {
                    Write-MonitorLog -Level WARN -LogFile $logFile -Message "Failed to load DB predictive baselines during cache '$cacheState' recovery: $($_.Exception.Message)"
                    if ($cacheState -eq 'corrupted') {
                        # Fail-safe: when corrupted cache cannot be reconciled with DB, do not replay historical events
                        $minEventTimeUtc = $collectorNowUtc
                    }
                }
            } elseif ($cacheState -eq 'corrupted') {
                $minEventTimeUtc = $collectorNowUtc
            }
        }

        $remoteNames = @($targets | Where-Object { $_.ComputerName -ine $localName } | ForEach-Object { $_.ComputerName })
        $reachMap = Test-TargetsReachability -ComputerNames $remoteNames -PingTimeoutMs $pingTimeoutMs -TcpPort 5985 -TcpTimeoutMs 1500 -BatchSize 25
        $staleDnsCount = 0
        $staleDnsEvents = @()

        foreach ($t in $targets) {
            $name      = $t.ComputerName
            $isLocal   = ($name -ieq $localName)
            $watchList = if ($isLocal) { @($config.LocalServerChecks.WatchServices) } else { @() }

            if ($isLocal) {
                $metrics = & $HealthCheckScriptBlock $watchList ([int]$config.Thresholds.SpoolerStuckMinutes) $predEnabled $predLookback $predMaxEvents $predIncludeCrash $collectorNowUtc
                Evaluate-HealthMetrics -DeviceId $t.DeviceId -Metrics $metrics -DeviceType $t.DeviceType -Department $t.Department `
                    -WatchServices $watchList -PingOk $true -Config $config -IsLocal $true -IsDbActive $isDbActive -IsDryRun $isDryRun -Credential $Credential -LogFile $logFile `
                    -SeenEventCache $seenEventCache -IncidentBaselines $incidentBaselines -MinEventTimeUtc $minEventTimeUtc -ReferenceTimeUtc $collectorNowUtc `
                    -SupportsRichAudit $supportsRichAudit -SupportsPolicyDb $supportsPolicyDb -SupportsPolicyColumns $supportsPolicyLogCols -PolicyRegistry $policyRegistry `
                    -IpAddress $t.IpAddress -DbOsName $t.OsName -SupportsNotifyOutbox $supportsNotifyOutbox

                if ($notifSettings.CompanionAppHealthUrl) {
                    $appHealth = Test-CompanionAppDatabaseHealth -HealthUrl $notifSettings.CompanionAppHealthUrl -TimeoutSec 5
                    if (-not $appHealth.Healthy) {
                        Write-MonitorLog -Level ERROR -LogFile $logFile -Message "Companion App DB health check failed: $($appHealth.Error)"
                        $itMeta = @{}
                        $itIncId = Open-OrUpdateIncident -DeviceId $t.DeviceId -ComputerName $name -Department $t.Department `
                            -IncidentType 'companion_app_db_unavailable' -Severity 'critical' `
                            -Summary "Companion app database (companion_app_db) unavailable: $($appHealth.Error)" `
                            -Details @{ app_status = $appHealth.AppStatus; db_status = $appHealth.DbStatus } `
                            -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile -OutMeta $itMeta
                        if ($supportsNotifyOutbox -and [int]$itMeta['OccurrenceCount'] -ge $notifSettings.ConfirmDbFailureCycles) {
                            Enqueue-CriticalNotification -DeviceId $t.DeviceId -IncidentId $itIncId -ComputerName $name -IpAddress $t.IpAddress -DeviceType $t.DeviceType `
                                -IncidentType 'companion_app_db_unavailable' -Category 'companion_app_db_unavailable' -Severity 'critical' `
                                -IncidentTitle 'Companion App Database Unavailable' `
                                -Description "Read-only companion app database connectivity check failed across $($itMeta['OccurrenceCount']) consecutive checks: $($appHealth.Error)" `
                                -RequiredAction 'Inspect PostgreSQL companion_app_db and companion application backend on MON-SERVER.' `
                                -MetricName 'Companion App DB Status' -CurrentValue $appHealth.DbStatus -ThresholdValue 'connected' `
                                -DetectedAtIso $itMeta['FirstDetectedAt'] `
                                -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                        }
                    } else {
                        $itResMeta = @{}
                        $itResCnt = Resolve-Incident -DeviceId $t.DeviceId -ComputerName $name -Department $t.Department -IncidentType 'companion_app_db_unavailable' -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile -OutMeta $itResMeta
                        if ($supportsNotifyOutbox -and $itResCnt -gt 0) {
                            Enqueue-RecoveryNotification -DeviceId $t.DeviceId -IncidentId ([long]$itResMeta['IncidentId']) -ComputerName $name -IpAddress $t.IpAddress -DeviceType $t.DeviceType `
                                -IncidentType 'companion_app_db_unavailable' -Category 'companion_app_db_unavailable' -IncidentTitle 'Companion App Database Restored' `
                                -MetricName 'Companion App DB Status' -RecoveredValue 'connected' -ThresholdValue 'connected' `
                                -RecoveredAtIso $itResMeta['ResolvedAt'] `
                                -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                        }
                    }
                }
                $script:DevicesChecked++
                continue
            }

            $probe    = $reachMap[$name.ToUpperInvariant()]
            $pingOk   = if ($probe) { [bool]$probe.PingOk } else { $false }
            $winrmOk  = if ($probe) { [bool]$probe.TcpOk } else { $false }
            $staleDns = ($probe -and $probe.PSObject.Properties['StaleDns'] -and [bool]$probe.StaleDns)

            if ($staleDns -or (-not $pingOk -and -not $winrmOk)) {
                $offReason = if ($staleDns) {
                    "Offline (stale DNS: $($probe.ResolvedIp) PTR=$($probe.PtrHost))"
                } else {
                    'Offline (ping and WinRM 5985 failed)'
                }
                $resCnt = 0
                $metUpdated = $false
                $dnsEvErr = $null
                try {
                    $resCnt = Resolve-Incident -DeviceId $t.DeviceId -ComputerName $name -Department $t.Department -IncidentType 'winrm_blocked' -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile
                    $rowsAff = Save-DeviceMetrics -DeviceId $t.DeviceId -LastStatus 'offline' -PingOk $false -WinRmOk $false `
                        -RawError $offReason -DbConfig $config.Database -IsDbActive $isDbActive
                    $metUpdated = (-not $isDbActive -or $rowsAff -ge 1)
                } catch {
                    $dnsEvErr = $_.Exception.Message
                    $script:TargetErrors++
                    Write-MonitorLog -Level ERROR -LogFile $logFile -Message "$name stale/offline DB update failed: $dnsEvErr"
                }
                if ($staleDns) {
                    $staleDnsCount++
                    $staleDnsEvents += [pscustomobject]@{
                        DeviceId         = $t.DeviceId
                        ComputerName     = $name
                        StaleIp          = $probe.ResolvedIp
                        VerifiedOwner    = $probe.PtrHost
                        Method           = 'PTR'
                        PtrVerified      = ($probe.PtrHost -and (($probe.PtrHost -split '\.')[0] -ine $name))
                        KerberosVerified = $false
                        ResolvedCount    = $resCnt
                        MetricsUpdated   = $metUpdated
                        Error            = $dnsEvErr
                    }
                }

                $isServer = ($t.DeviceType -in @('server', 'dc'))
                $openWsOffline = ($config.Schedule.PSObject.Properties['OpenWorkstationOfflineIncidents'] -and [bool]$config.Schedule.OpenWorkstationOfflineIncidents)

                if ($isServer -or ($openWsOffline -and (-not $t.ShiftAware -or $shiftActive))) {
                    Write-MonitorLog -Level WARN -LogFile $logFile -Message "$name is OFFLINE ($offReason)"
                    $offMeta = @{}
                    $offIncId = Open-OrUpdateIncident -DeviceId $t.DeviceId -ComputerName $name -Department $t.Department `
                        -IncidentType 'device_offline' -Severity $(if ($isServer) { 'critical' } else { 'warning' }) `
                        -Summary "$name unreachable ($offReason)." `
                        -Details @{ shift_aware = $t.ShiftAware; stale_dns = $staleDns } `
                        -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile -OutMeta $offMeta
                    if ($isServer -and $supportsNotifyOutbox -and [int]$offMeta['OccurrenceCount'] -ge $notifSettings.ConfirmOfflineCycles) {
                        $catName = if ($t.DeviceType -eq 'dc') { 'dc_unavailable' } else { 'server_unavailable' }
                        $titleTxt = if ($t.DeviceType -eq 'dc') { 'Domain Controller Unavailable' } else { 'Critical Server Unavailable' }
                        Enqueue-CriticalNotification -DeviceId $t.DeviceId -IncidentId $offIncId -ComputerName $name -IpAddress $t.IpAddress -DeviceType $t.DeviceType `
                            -IncidentType 'device_offline' -Category $catName -Severity 'critical' `
                            -IncidentTitle $titleTxt `
                            -Description "$name ($($t.IpAddress)) failed ping and WinRM reachability across $($offMeta['OccurrenceCount']) consecutive checks ($offReason)." `
                            -MetricName 'Reachability' -CurrentValue 'Offline' -ThresholdValue 'Online' `
                            -DetectedAtIso $offMeta['FirstDetectedAt'] `
                            -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                    }
                } elseif (-not $isServer -and -not $openWsOffline) {
                    $noteTxt = if ($staleDns) { "DNS $($probe.ResolvedIp) points to $($probe.PtrHost) after DHCP rotation; cleared false winrm_blocked" } else { 'status recorded; generic workstation offline incident suppressed' }
                    Write-MonitorLog -Level INFO -LogFile $logFile -Message "$name is offline ($noteTxt)"
                } else {
                    Write-MonitorLog -Level INFO -LogFile $logFile -Message "$name is offline outside shift hours (suppressed)"
                }
                $script:DevicesChecked++
                continue
            }

            if (-not $winrmOk) {
                $msg = "$name responds to ping, but WinRM (5985) is unreachable"
                Write-MonitorLog -Level WARN -LogFile $logFile -Message $msg
                Resolve-Incident -DeviceId $t.DeviceId -ComputerName $name -Department $t.Department -IncidentType 'device_offline' -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                Save-DeviceMetrics -DeviceId $t.DeviceId -LastStatus 'winrm_blocked' -PingOk $true -WinRmOk $false `
                    -RawError $msg -DbConfig $config.Database -IsDbActive $isDbActive | Out-Null
                Open-OrUpdateIncident -DeviceId $t.DeviceId -ComputerName $name -Department $t.Department `
                    -IncidentType 'winrm_blocked' -Severity 'warning' `
                    -Summary $msg -Details @{ port = 5985 } `
                    -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                $script:DevicesChecked++
                continue
            }

            $remoteWinRmTargets += [pscustomobject]@{ Target = $t; PingOk = $pingOk; WatchList = $watchList }
        }

        # Bounded concurrent WinRM fan-out for reachable hosts
        if ($remoteWinRmTargets.Count -gt 0) {
            $sessionOpt = New-PSSessionOption -OpenTimeout $config.Execution.WinRMOpenTimeoutMs -OperationTimeout $config.Execution.WinRMOperationTimeoutMs
            $invParams = @{
                ComputerName  = @($remoteWinRmTargets | ForEach-Object { $_.Target.ComputerName })
                ThrottleLimit = $config.Execution.ThrottleLimit
                SessionOption = $sessionOpt
                ScriptBlock   = $HealthCheckScriptBlock
                ArgumentList  = @(, @(), [int]$config.Thresholds.SpoolerStuckMinutes, $predEnabled, $predLookback, $predMaxEvents, $predIncludeCrash, $collectorNowUtc)
                ErrorAction   = 'Continue'
                ErrorVariable = 'winrmErrors'
            }
            if ($Credential) { $invParams['Credential'] = $Credential }

            $remoteResults = @(Invoke-Command @invParams)
            $respondedNames = @($remoteResults | ForEach-Object { $_.ComputerName.ToUpperInvariant() })
            $verifiedIpHosts = @{}

            foreach ($m in $remoteResults) {
                $entry = $remoteWinRmTargets | Where-Object { $_.Target.ComputerName -ieq $m.ComputerName } | Select-Object -First 1
                if (-not $entry) { continue }
                $t = $entry.Target
                $rProbe = $reachMap[$t.ComputerName.ToUpperInvariant()]
                $kerbMatch = ($m.ComputerName -ieq $t.ComputerName)
                $liveIp = if ($kerbMatch -and $rProbe -and $rProbe.PSObject.Properties['ResolvedIp'] -and $rProbe.ResolvedIp -and -not ($rProbe.PSObject.Properties['StaleDns'] -and $rProbe.StaleDns)) {
                    $rProbe.ResolvedIp
                } else {
                    $t.IpAddress
                }
                if ($kerbMatch -and $rProbe -and $rProbe.PSObject.Properties['ResolvedIp'] -and $rProbe.ResolvedIp -and $rProbe.ResolvedIp -ne '0.0.0.0') {
                    $verifiedIpHosts[$rProbe.ResolvedIp] = $t.ComputerName
                }
                $offResMeta = @{}
                $offResCnt = Resolve-Incident -DeviceId $t.DeviceId -ComputerName $t.ComputerName -Department $t.Department -IncidentType 'device_offline' -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile -OutMeta $offResMeta
                if ($t.DeviceType -in @('server', 'dc') -and $supportsNotifyOutbox -and $offResCnt -gt 0) {
                    $catName = if ($t.DeviceType -eq 'dc') { 'dc_unavailable' } else { 'server_unavailable' }
                    $titleTxt = if ($t.DeviceType -eq 'dc') { 'Domain Controller Restored' } else { 'Critical Server Restored' }
                    Enqueue-RecoveryNotification -DeviceId $t.DeviceId -IncidentId ([long]$offResMeta['IncidentId']) -ComputerName $t.ComputerName -IpAddress $liveIp -DeviceType $t.DeviceType `
                        -IncidentType 'device_offline' -Category $catName -IncidentTitle $titleTxt `
                        -MetricName 'Reachability' -RecoveredValue 'Online' -ThresholdValue 'Online' `
                        -RecoveredAtIso $offResMeta['ResolvedAt'] `
                        -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                }
                Resolve-Incident -DeviceId $t.DeviceId -ComputerName $t.ComputerName -Department $t.Department -IncidentType 'winrm_blocked'  -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                Evaluate-HealthMetrics -DeviceId $t.DeviceId -Metrics $m -DeviceType $t.DeviceType -Department $t.Department `
                    -WatchServices $entry.WatchList -PingOk $entry.PingOk -Config $config -IsLocal $false -IsDbActive $isDbActive -IsDryRun $isDryRun -Credential $Credential -LogFile $logFile `
                    -SeenEventCache $seenEventCache -IncidentBaselines $incidentBaselines -MinEventTimeUtc $minEventTimeUtc -ReferenceTimeUtc $collectorNowUtc `
                    -SupportsRichAudit $supportsRichAudit -SupportsPolicyDb $SupportsPolicyDb -SupportsPolicyColumns $supportsPolicyLogCols -PolicyRegistry $policyRegistry `
                    -IpAddress $liveIp -DbOsName $t.OsName -SupportsNotifyOutbox $supportsNotifyOutbox
                $script:DevicesChecked++
            }

            foreach ($entry in $remoteWinRmTargets) {
                $t = $entry.Target
                if ($respondedNames -notcontains $t.ComputerName.ToUpperInvariant()) {
                    $rProbe = $reachMap[$t.ComputerName.ToUpperInvariant()]
                    $collidingHost = if ($rProbe -and $rProbe.PSObject.Properties['ResolvedIp'] -and $rProbe.ResolvedIp -and $verifiedIpHosts.ContainsKey($rProbe.ResolvedIp)) {
                        $verifiedIpHosts[$rProbe.ResolvedIp]
                    } else { $null }
                    if ($collidingHost -and ($collidingHost -ine $t.ComputerName)) {
                        $staleDnsCount++
                        Write-MonitorLog -Level INFO -LogFile $logFile -Message "$($t.ComputerName) is offline (DNS $($rProbe.ResolvedIp) verified active on $collidingHost; cleared false winrm_blocked)"
                        $resCnt = 0
                        $metUpdated = $false
                        $dnsEvErr = $null
                        try {
                            $resCnt = Resolve-Incident -DeviceId $t.DeviceId -ComputerName $t.ComputerName -Department $t.Department -IncidentType 'winrm_blocked' -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile
                            $rowsAff = Save-DeviceMetrics -DeviceId $t.DeviceId -LastStatus 'offline' -PingOk $false -WinRmOk $false `
                                -RawError "Offline (stale DNS: $($rProbe.ResolvedIp) active on $collidingHost)" -DbConfig $config.Database -IsDbActive $isDbActive
                            $metUpdated = (-not $isDbActive -or $rowsAff -ge 1)
                        } catch {
                            $dnsEvErr = $_.Exception.Message
                            $script:TargetErrors++
                            Write-MonitorLog -Level ERROR -LogFile $logFile -Message "$($t.ComputerName) Kerberos collision DB update failed: $dnsEvErr"
                        }
                        $staleDnsEvents += [pscustomobject]@{
                            DeviceId         = $t.DeviceId
                            ComputerName     = $t.ComputerName
                            StaleIp          = $rProbe.ResolvedIp
                            VerifiedOwner    = $collidingHost
                            Method           = 'Kerberos'
                            PtrVerified      = $false
                            KerberosVerified = $true
                            ResolvedCount    = $resCnt
                            MetricsUpdated   = $metUpdated
                            Error            = $dnsEvErr
                        }
                        $script:DevicesChecked++
                        continue
                    }
                    $errDetail = "TCP 5985 is open on $($t.ComputerName), but WinRM Invoke-Command failed (check permissions/GPO)."
                    Write-MonitorLog -Level WARN -LogFile $logFile -Message $errDetail
                    Resolve-Incident -DeviceId $t.DeviceId -ComputerName $t.ComputerName -Department $t.Department -IncidentType 'device_offline' -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                    Save-DeviceMetrics -DeviceId $t.DeviceId -LastStatus 'winrm_error' -PingOk $entry.PingOk -WinRmOk $false `
                        -RawError $errDetail -DbConfig $config.Database -IsDbActive $isDbActive | Out-Null
                    Open-OrUpdateIncident -DeviceId $t.DeviceId -ComputerName $t.ComputerName -Department $t.Department `
                        -IncidentType 'winrm_blocked' -Severity 'warning' `
                        -Summary $errDetail -Details @{ ping_ok = $entry.PingOk; port_5985 = $true } `
                        -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                    $script:DevicesChecked++
                    $script:TargetErrors++
                }
            }
        }

        # Optional AD Security Event 4740 burst check on DC-01.corp.example.com
        if ($config.SecurityMonitoring.EnableLockoutCheck) {
            try {
                $since = (Get-Date).AddMinutes(-[int]$config.SecurityMonitoring.LookbackMinutes)
                $lockouts = @(Get-WinEvent -ComputerName $config.Environment.DomainController -FilterHashtable @{
                    LogName   = 'Security'
                    Id        = 4740
                    StartTime = $since
                } -ErrorAction SilentlyContinue)
                if ($lockouts.Count -gt 0) {
                    $dcTarget = $targets | Where-Object { $_.DeviceType -eq 'dc' } | Select-Object -First 1
                    $dcId = if ($dcTarget) { [long]$dcTarget.DeviceId } else { 0L }
                    $dcNm = if ($dcTarget) { $dcTarget.ComputerName } else { 'DC' }
                    $dcIp = if ($dcTarget -and $dcTarget.IpAddress) { $dcTarget.IpAddress } else { '10.0.0.5' }
                    Invoke-SecurityLockoutBurstCheck -LockoutEvents $lockouts -DcDeviceId $dcId -DcName $dcNm -DcIp $dcIp `
                        -BurstThreshold $notifSettings.CriticalLockoutBurstCount -SupportsNotifyOutbox $supportsNotifyOutbox `
                        -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile | Out-Null
                }
            } catch {
                Write-MonitorLog -Level WARN -LogFile $logFile -Message "Security log check skipped/failed: $($_.Exception.Message)"
            }
        }

        if (-not $isDryRun) {
            if ($policyRegistry -and $policyRegistry.Valid) {
                $shEndList = @()
                if ($staleDnsEvents.Count -gt 0 -or $staleDnsCount -gt 0) {
                    $shEndList += Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-DNS-RECONCILE' -PolicyRegistry $policyRegistry -Config $config `
                        -IsDbActive $isDbActive -IsDryRun $isDryRun -SupportsRichAudit $supportsRichAudit -SupportsPolicyColumns $supportsPolicyLogCols -StaleDnsCount $staleDnsCount -StaleDnsEvents $staleDnsEvents -LogFile $logFile
                }
                $shEndList += Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-LOG-RETENTION-CLEANUP' -PolicyRegistry $policyRegistry -Config $config `
                    -IsDbActive $isDbActive -IsDryRun $isDryRun -SupportsRichAudit $supportsRichAudit -SupportsPolicyColumns $supportsPolicyLogCols -LogFile $logFile
                foreach ($shRes in $shEndList) {
                    if ($shRes -and $shRes.Attempted -and $shRes.Status -in @('succeeded', 'failed', 'verification_failed')) {
                        Invoke-RemediationFailureNotification -DeviceId 0L -ComputerName $localName -IpAddress $config.Environment.MonitoringServerIP `
                            -DeviceType 'server' -PolicyId $shRes.PolicyId -RemediationStatus $shRes.Status -FailureReason $shRes.ReasonCode `
                            -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $supportsNotifyOutbox `
                            -Config $config -IsDbActive $isDbActive -IsDryRun $isDryRun -LogFile $logFile
                    }
                }
            } else {
                Invoke-LogCleanup -LogDirectory $config.Execution.LogDirectory -RetentionDays ([int]$config.Execution.LogRetentionDays)
            }
        }

        if ($script:TargetErrors -gt 0) {
            $runStatus = 'partial'
        }
    } catch {
        $runStatus = 'failed'
        $runError  = $_.Exception.Message
        $exitCode  = 1
        Write-MonitorLog -Level ERROR -LogFile $logFile -Message "FATAL ERROR: $runError"
        Write-MonitorEventLog -Message "Proactive Monitor fatal error: $runError" -EntryType Error -EventId 2001
    } finally {
        $runSw.Stop()
        if (-not $isDryRun -and $seenEventCache -and $seenCachePath) {
            try {
                Save-PredictiveEventCache -CachePath $seenCachePath -Cache $seenEventCache -ReferenceTimeUtc $collectorNowUtc -RetentionMinutes $dedupeRetentionMin
            } catch {
                Write-MonitorLog -Level WARN -LogFile $logFile -Message "Failed to save predictive event dedupe cache: $($_.Exception.Message)"
            }
        }
        if ($isDbActive -and $runId -gt 0) {
            try {
                Complete-MonitorRun -RunId $runId -Status $runStatus -DevicesChecked $script:DevicesChecked `
                    -IncidentsOpened $script:IncidentsOpened -DurationMs ([int]$runSw.ElapsedMilliseconds) `
                    -ErrorMessage $runError -DbConfig $config.Database -IsDbActive $isDbActive
            } catch {
                $finErr = "Failed to update monitor_runs id=${runId}: $($_.Exception.Message)"
                Write-MonitorLog -Level ERROR -LogFile $logFile -Message $finErr
                Write-MonitorEventLog -Message $finErr -EntryType Error -EventId 2004
                if ($exitCode -eq 0) { $exitCode = 1 }
            }
        }
        Write-MonitorLog -Level INFO -LogFile $logFile -Message "Proactive Monitor cycle complete (Status=$runStatus, Devices=$($script:DevicesChecked), NewIncidents=$($script:IncidentsOpened), DurationMs=$($runSw.ElapsedMilliseconds))."
    }

    if ($exitCode -ne 0) {
        exit $exitCode
    }
} finally {
    if ($mutexAcquired) {
        try { $mutex.ReleaseMutex() } catch {}
    }
    $mutex.Dispose()
}
}
