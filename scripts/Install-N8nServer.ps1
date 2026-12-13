<#
.SYNOPSIS
    Installs an isolated n8n instance inside C:\ProactiveMonitor\n8n\ on MON-SERVER (10.0.0.10)
    using portable Node.js LTS (zero MSI installer, zero server reboot, zero collision with IT Desk :8000).
.DESCRIPTION
    Run in an elevated PowerShell prompt on MON-SERVER (10.0.0.10).
    - Downloads Node.js LTS portable zip to C:\ProactiveMonitor\n8n\node\ (unless already present).
    - Installs n8n locally into C:\ProactiveMonitor\n8n\app\ (never touches global npm or system PATH).
    - Creates Start-N8nServer.ps1 launcher and C:\ProactiveMonitor\n8n\n8n.env (ACLs locked to SYSTEM/Administrators).
    - Configures LAN-only firewall rule Proactive_Monitor_n8n_5678 (10.0.0.0/24).
    - Registers Scheduled Task Proactive-ITMonitor-n8n running as NT AUTHORITY\SYSTEM.
#>
[CmdletBinding()]
param(
    [string]$N8nRoot = 'C:\ProactiveMonitor\n8n',
    [string]$NodeVersion = '22.12.0',
    [string]$N8nVersion = '1.85.4',
    [int]$Port = 5678,
    [string]$LanSubnet = '10.0.0.0/24',
    [string]$FromEmail = 'alerts@example.com',
    [string]$AlertRecipients = '',
    [string]$PortalUrl = 'http://127.0.0.1:8080/',
    [switch]$StartTask,
    [switch]$ForceReinstall
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$nodeDir  = Join-Path $N8nRoot 'node'
$appDir   = Join-Path $N8nRoot 'app'
$dataDir  = Join-Path $N8nRoot 'data'
$logsDir  = Join-Path $N8nRoot 'logs'
$envFile  = Join-Path $N8nRoot 'n8n.env'
$launcher = Join-Path $N8nRoot 'Start-N8nServer.ps1'

New-Item -ItemType Directory -Path $N8nRoot, $appDir, $dataDir, $logsDir -Force | Out-Null
icacls $N8nRoot /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

$nodeExe = Join-Path $nodeDir 'node.exe'
$npmCmd  = Join-Path $nodeDir 'npm.cmd'

if (-not (Test-Path $nodeExe)) {
    $zipName = "node-v$NodeVersion-win-x64.zip"
    $zipUrl  = "https://nodejs.org/dist/v$NodeVersion/$zipName"
    $tmpZip  = Join-Path $env:TEMP $zipName
    $tmpExt  = Join-Path $env:TEMP ("node_extract_" + [guid]::NewGuid().ToString('N'))

    Write-Host "Downloading portable Node.js v$NodeVersion from $zipUrl..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $zipUrl -OutFile $tmpZip -UseBasicParsing -TimeoutSec 120
    try {
        Expand-Archive -Path $tmpZip -DestinationPath $tmpExt -Force
        $inner = Get-ChildItem -Path $tmpExt -Directory | Select-Object -First 1
        if (-not $inner) { throw "Extracted Node.js directory not found in $tmpExt" }
        if (Test-Path $nodeDir) { Remove-Item $nodeDir -Recurse -Force }
        Move-Item -Path $inner.FullName -Destination $nodeDir -Force
    } finally {
        Remove-Item $tmpZip -Force -ErrorAction SilentlyContinue
        Remove-Item $tmpExt -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Test-Path $nodeExe) -or -not (Test-Path $npmCmd)) {
    throw "Node.js portable installation failed: missing $nodeExe or $npmCmd"
}
Write-Host "Using Node.js: $(& $nodeExe -v)" -ForegroundColor Green

$n8nBin = Join-Path $appDir 'node_modules\.bin\n8n.cmd'
if ($ForceReinstall -and (Test-Path (Join-Path $appDir 'node_modules'))) {
    Remove-Item (Join-Path $appDir 'node_modules') -Recurse -Force
    Remove-Item (Join-Path $appDir 'package-lock.json') -Force -ErrorAction SilentlyContinue
}
if (-not (Test-Path $n8nBin)) {
    $pkgJson = Join-Path $appDir 'package.json'
    if (-not (Test-Path $pkgJson)) {
        '{"name":"proactive-n8n-host","private":true}' | Set-Content -Path $pkgJson -Encoding UTF8
    }
    Write-Host "Installing n8n@$N8nVersion into $appDir (this may take 2-4 minutes)..." -ForegroundColor Cyan
    $env:Path = "$nodeDir;$env:Path"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    Push-Location $appDir
    try {
        & $npmCmd install "n8n@$N8nVersion" --omit=dev --no-audit --no-fund 2>&1 | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 0) {
            throw "npm install n8n failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
        $ErrorActionPreference = $prevEap
    }
}
if (-not (Test-Path $n8nBin)) {
    throw "n8n binary not found after install at $n8nBin"
}
Write-Host "n8n installed at $n8nBin" -ForegroundColor Green

if (-not (Test-Path $envFile)) {
    $envLines = @(
        "N8N_HOST=0.0.0.0"
        "N8N_PORT=$Port"
        "N8N_PROTOCOL=http"
        "N8N_SECURE_COOKIE=false"
        "N8N_USER_FOLDER=$dataDir"
        "N8N_DIAGNOSTICS_ENABLED=false"
        "N8N_VERSION_NOTIFICATIONS_ENABLED=false"
        "N8N_PERSONALIZATION_ENABLED=false"
        "N8N_BLOCK_ENV_ACCESS_IN_NODE=false"
        "GENERIC_TIMEZONE=Africa/Cairo"
        "TZ=Africa/Cairo"
        "PROACTIVE_MON_PORTAL_URL=$PortalUrl"
        "PROACTIVE_MON_SMTP_FROM=$FromEmail"
        "PROACTIVE_MON_ALERT_RECIPIENTS=$AlertRecipients"
    )
    [System.IO.File]::WriteAllLines($envFile, $envLines, (New-Object System.Text.UTF8Encoding($false)))
    icacls $envFile /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:F" "BUILTIN\Administrators:F" | Out-Null
    Write-Host "Created n8n environment config: $envFile" -ForegroundColor Green
}

$launcherCode = @'
$ErrorActionPreference = 'Continue'
$n8nRoot = Split-Path $MyInvocation.MyCommand.Path -Parent
$nodeDir = Join-Path $n8nRoot 'node'
$appDir  = Join-Path $n8nRoot 'app'
$envFile = Join-Path $n8nRoot 'n8n.env'
$logFile = Join-Path $n8nRoot 'logs\n8n_service.log'

$env:Path = "$nodeDir;$env:Path"
if (Test-Path $envFile) {
    foreach ($line in (Get-Content -Path $envFile)) {
        $t = $line.Trim().TrimStart([char]0xFEFF)
        if (-not $t -or $t.StartsWith('#')) { continue }
        $parts = $t -split '=', 2
        if ($parts.Count -eq 2) {
            [Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), 'Process')
        }
    }
}

$n8nJs = Join-Path $appDir 'node_modules\n8n\bin\n8n'
$nodeExe = Join-Path $nodeDir 'node.exe'
Set-Location $appDir
& $nodeExe $n8nJs start >> $logFile 2>&1
exit $LASTEXITCODE
'@
$launcherCode | Set-Content -Path $launcher -Encoding UTF8

# Firewall rule: allow TCP 5678 from company LAN subnet only
$fwName = "Proactive_Monitor_n8n_$Port"
$existingFw = Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue
if ($existingFw) { Remove-NetFirewallRule -DisplayName $fwName }
New-NetFirewallRule `
    -DisplayName $fwName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Port `
    -RemoteAddress $LanSubnet `
    -Profile Domain, Private | Out-Null
Write-Host "Firewall rule '$fwName' configured for $LanSubnet TCP/$Port." -ForegroundColor Green

$psExe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction `
    -Execute $psExe `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$launcher`"" `
    -WorkingDirectory $N8nRoot
$bootTrigger = New-ScheduledTaskTrigger -AtStartup
$bootTrigger.Delay = 'PT45S'
$settings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask `
    -TaskName 'Proactive-ITMonitor-n8n' `
    -Action $action `
    -Trigger $bootTrigger `
    -Settings $settings `
    -Principal $principal `
    -Force | Out-Null
Write-Host "Scheduled task 'Proactive-ITMonitor-n8n' registered." -ForegroundColor Green

if ($StartTask) {
    Start-ScheduledTask -TaskName 'Proactive-ITMonitor-n8n'
    Write-Host "Started Proactive-ITMonitor-n8n (allow ~20s for initial SQLite/n8n startup on http://10.0.0.10:$Port)." -ForegroundColor Cyan
}
