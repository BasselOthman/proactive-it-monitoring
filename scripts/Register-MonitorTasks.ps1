<#
.SYNOPSIS
    Registers Scheduled Tasks Proactive-ITMonitor and Proactive-ITMonitor-Watchdog on MON-SERVER.
.DESCRIPTION
    Run in an elevated PowerShell prompt on MON-SERVER (10.0.0.10).
    Prompts for the CORP\svc_itmonitor credential (or accepts -Credential) so both tasks run
    unattended under CORP\svc_itmonitor whether logged in or not. Passwords are never stored in files.
.EXAMPLE
    .\Register-MonitorTasks.ps1
#>
[CmdletBinding()]
param(
    [System.Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'

if (-not $Credential) {
    $Credential = Get-Credential -UserName 'CORP\svc_itmonitor' -Message 'Enter password for CORP\svc_itmonitor to register scheduled tasks'
}
$plainPass = $Credential.GetNetworkCredential().Password
if (-not $plainPass) {
    throw 'Empty password supplied; aborted.'
}

$psExe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$workDir = 'C:\ProactiveMonitor'

# 1. Main Monitoring Task: Proactive-ITMonitor
$mainAction = New-ScheduledTaskAction `
    -Execute $psExe `
    -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProactiveMonitor\scripts\Invoke-ProactiveMonitor.ps1"' `
    -WorkingDirectory $workDir

$mainTriggerLoop = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
$mainTriggerBoot = New-ScheduledTaskTrigger -AtStartup
$mainTriggerBoot.Delay = 'PT1M'

$mainSettings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 4) `
    -RestartCount 1 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -RunOnlyIfNetworkAvailable

Register-ScheduledTask `
    -TaskName 'Proactive-ITMonitor' `
    -Action $mainAction `
    -Trigger @($mainTriggerLoop, $mainTriggerBoot) `
    -Settings $mainSettings `
    -User $Credential.UserName `
    -Password $plainPass `
    -Force | Out-Null

# Allow CORP\svc_itmonitor (used by Watchdog) to read Proactive-ITMonitor task state
$mainTaskFile = 'C:\Windows\System32\Tasks\Proactive-ITMonitor'
if (Test-Path $mainTaskFile) {
    icacls $mainTaskFile /grant 'CORP\svc_itmonitor:(R)' | Out-Null
}

Write-Host 'Registered task: Proactive-ITMonitor (every 5 min, IgnoreNew, PT4M, RestartCount=1)' -ForegroundColor Green

# 2. Independent Watchdog Task: Proactive-ITMonitor-Watchdog
$wdAction = New-ScheduledTaskAction `
    -Execute $psExe `
    -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProactiveMonitor\scripts\Invoke-MonitorWatchdog.ps1"' `
    -WorkingDirectory $workDir

$wdTriggerLoop = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(3) -RepetitionInterval (New-TimeSpan -Minutes 5)
$wdTriggerBoot = New-ScheduledTaskTrigger -AtStartup
$wdTriggerBoot.Delay = 'PT3M'

$wdSettings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 2) `
    -RestartCount 1 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries

Register-ScheduledTask `
    -TaskName 'Proactive-ITMonitor-Watchdog' `
    -Action $wdAction `
    -Trigger @($wdTriggerLoop, $wdTriggerBoot) `
    -Settings $wdSettings `
    -User $Credential.UserName `
    -Password $plainPass `
    -Force | Out-Null

$plainPass = $null

Write-Host 'Registered task: Proactive-ITMonitor-Watchdog (every 5 min, offset +2m)' -ForegroundColor Green
Get-ScheduledTask -TaskName 'Proactive-ITMonitor', 'Proactive-ITMonitor-Watchdog' |
    Select-Object TaskName, State, @{N='RunAs';E={$_.Principal.UserId}}, @{N='LogonType';E={$_.Principal.LogonType}} |
    Format-Table -AutoSize
