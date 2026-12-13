<#
.SYNOPSIS
    Safely backs up target deployment files, deploys repository updates,
    verifies exact SHA256 hashes, and optionally restarts the Portal task.
.DESCRIPTION
    Run from the repository root (or pass -RepoRoot and -TargetRoot).
    Does NOT modify production config files, secrets, or co-hosted services.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = (Split-Path $PSScriptRoot -Parent),
    [string]$TargetRoot = 'C:\ProactiveMonitor',
    [string]$RemoteComputer = '',
    [switch]$RestartPortal
)

$ErrorActionPreference = 'Stop'

$deployFiles = @(
    'config\monitoring.config.example.json',
    'config\remediation.policies.json',
    'portal\portal_config.example.json',
    'portal\app\config.py',
    'portal\app\main.py',
    'portal\app\security.py',
    'portal\app\routers\monitoring.py',
    'portal\app\routers\notifications.py',
    'portal\tests\test_portal_api.py',
    'scripts\Invoke-ProactiveMonitor.ps1',
    'scripts\Invoke-MonitorWatchdog.ps1',
    'scripts\Set-N8nSecrets.ps1',
    'scripts\Install-N8nServer.ps1',
    'n8n\wf1_critical_incident_notification.json',
    'n8n\wf2_recovery_notification.json',
    'n8n\wf3_notification_health.json'
)

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$backupDir = Join-Path $TargetRoot "backups\pre_deploy_$ts"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

Write-Host "1. Backing up existing files to $backupDir..." -ForegroundColor Cyan
foreach ($rel in ($deployFiles + @('config\monitoring.config.json', 'portal\portal_config.json'))) {
    $dst = Join-Path $TargetRoot $rel
    if (Test-Path $dst) {
        $bakDst = Join-Path $backupDir $rel
        $bakParent = Split-Path $bakDst -Parent
        if (-not (Test-Path $bakParent)) { New-Item -ItemType Directory -Path $bakParent -Force | Out-Null }
        Copy-Item -Path $dst -Destination $bakDst -Force
    }
}

Write-Host "2. Deploying repository files and verifying SHA256..." -ForegroundColor Cyan
foreach ($rel in $deployFiles) {
    $src = Join-Path $RepoRoot $rel
    $dst = Join-Path $TargetRoot $rel
    if (-not (Test-Path $src)) { throw "Missing repo file: $src" }
    $dstParent = Split-Path $dst -Parent
    if (-not (Test-Path $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
    Copy-Item -Path $src -Destination $dst -Force
    $srcHash = (Get-FileHash -Path $src -Algorithm SHA256).Hash
    $dstHash = (Get-FileHash -Path $dst -Algorithm SHA256).Hash
    if ($srcHash -ne $dstHash) {
        throw "SHA256 mismatch for ${rel}: src=$srcHash dst=$dstHash"
    }
    Write-Host "  [OK] $rel ($dstHash)" -ForegroundColor Green
}

if ($RestartPortal) {
    Write-Host "3. Restarting Proactive-ITMonitor-Portal..." -ForegroundColor Cyan
    $restartBlock = {
        Stop-ScheduledTask -TaskName 'Proactive-ITMonitor-Portal' -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Start-ScheduledTask -TaskName 'Proactive-ITMonitor-Portal'
    }
    if ($RemoteComputer) {
        Invoke-Command -ComputerName $RemoteComputer -ScriptBlock $restartBlock
    } else {
        & $restartBlock
    }
}

Write-Host "Deployment complete (live configs and secrets preserved)." -ForegroundColor Green
