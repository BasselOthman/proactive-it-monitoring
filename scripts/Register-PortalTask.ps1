<#
.SYNOPSIS
    Deploys the isolated Python venv, scheduled task (Proactive-ITMonitor-Portal),
    and LAN-only firewall rule for port 8080 on MON-SERVER (10.0.0.10).
.DESCRIPTION
    Run in an elevated PowerShell prompt on MON-SERVER (10.0.0.10).
    Runs in an isolated venv with zero interference to co-hosted services.
#>
[CmdletBinding()]
param(
    [string]$PortalDir = 'C:\ProactiveMonitor\portal',
    [string]$BasePython = 'C:\Users\Administrator\AppData\Local\Programs\Python\Python310\python.exe',
    [int]$Port = 8080,
    [string]$LanSubnet = '10.0.0.0/24'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $BasePython)) {
    throw "Base Python 3.10 not found at $BasePython"
}
if (-not (Test-Path $PortalDir)) {
    throw "Portal directory not found at $PortalDir"
}

$venvDir = Join-Path $PortalDir '.venv'
$venvPython = Join-Path $venvDir 'Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Write-Host "Creating isolated venv (--system-site-packages) at $venvDir..." -ForegroundColor Cyan
    & $BasePython -m venv --system-site-packages $venvDir
}

$secretsDir = Join-Path $PortalDir 'secrets'
$logsDir = Join-Path $PortalDir 'logs'
New-Item -ItemType Directory -Path $secretsDir, $logsDir -Force | Out-Null

# Lock portal directory and secrets strictly to SYSTEM and Administrators
icacls $PortalDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
icacls $secretsDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

# Firewall rule: allow TCP 8080 from company LAN subnet only
$fwName = "Proactive_Monitor_Portal_$Port"
$existingFw = Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue
if ($existingFw) {
    Remove-NetFirewallRule -DisplayName $fwName
}
New-NetFirewallRule `
    -DisplayName $fwName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Port `
    -RemoteAddress $LanSubnet `
    -Profile Domain, Private | Out-Null
Write-Host "Firewall rule '$fwName' configured for $LanSubnet TCP/$Port." -ForegroundColor Green

# Register Scheduled Task running as NT AUTHORITY\SYSTEM (matches Python ACLs; isolated from IT Desk)
$action = New-ScheduledTaskAction `
    -Execute $venvPython `
    -Argument "-m uvicorn app.main:app --host 0.0.0.0 --port $Port" `
    -WorkingDirectory $PortalDir

$bootTrigger = New-ScheduledTaskTrigger -AtStartup
$bootTrigger.Delay = 'PT30S'

$settings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries

$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest

Register-ScheduledTask `
    -TaskName 'Proactive-ITMonitor-Portal' `
    -Action $action `
    -Trigger $bootTrigger `
    -Settings $settings `
    -Principal $principal `
    -Force | Out-Null

Write-Host "Scheduled task 'Proactive-ITMonitor-Portal' registered on port $Port." -ForegroundColor Green
