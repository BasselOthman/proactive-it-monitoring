<#
.SYNOPSIS
    Generates or stores DPAPI-protected n8n integration secrets for the Monitoring Portal
    and PowerShell Collector/Watchdog without ever writing plaintext secrets to disk or Git.
.DESCRIPTION
    Run in an elevated PowerShell prompt on MON-SERVER (10.0.0.10):
      1. Generates (or accepts) the shared Notification API Token used between n8n and Portal :8080,
         and protects it via LocalMachine DPAPI to C:\ProactiveMonitor\portal\secrets\n8n_api_token.dpapi
         (ACL locked strictly to NT AUTHORITY\SYSTEM and BUILTIN\Administrators).
      2. Generates (or accepts) the n8n Webhook Secret used by Collector/Watchdog to trigger
         authenticated n8n webhooks, and protects it via LocalMachine DPAPI to
         C:\ProactiveMonitor\secrets\n8n_webhook_secret.dpapi (ACL locked strictly to
         SYSTEM, Administrators, and Read-Only for CORP\svc_itmonitor).
#>
[CmdletBinding()]
param(
    [string]$PortalTokenPath = 'C:\ProactiveMonitor\portal\secrets\n8n_api_token.dpapi',
    [string]$WebhookSecretPath = 'C:\ProactiveMonitor\secrets\n8n_webhook_secret.dpapi',
    [string]$CollectorAccount = 'CORP\svc_itmonitor',
    [System.Security.SecureString]$PortalApiToken,
    [System.Security.SecureString]$WebhookSecret
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

function New-RandomSecureToken {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
    return (ConvertTo-SecureString -String $hex -AsPlainText -Force)
}

function Save-LocalMachineDpapiSecret {
    param(
        [System.Security.SecureString]$Secret,
        [string]$Path,
        [string]$ExtraReadAccount = $null
    )
    $dir = Split-Path $Path -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
    try {
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        $protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
            [System.Text.Encoding]::UTF8.GetBytes($plain),
            $null,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine
        )
        [System.IO.File]::WriteAllBytes($Path, $protectedBytes)
        if ($ExtraReadAccount) {
            icacls $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:F" "BUILTIN\Administrators:F" "${ExtraReadAccount}:R" | Out-Null
        } else {
            icacls $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:F" "BUILTIN\Administrators:F" | Out-Null
        }
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $plain = $null
    }
}

if (-not $PortalApiToken) { $PortalApiToken = New-RandomSecureToken }
if (-not $WebhookSecret)  { $WebhookSecret  = New-RandomSecureToken }

$portalDir = Split-Path $PortalTokenPath -Parent
if (-not (Test-Path $portalDir)) { New-Item -ItemType Directory -Path $portalDir -Force | Out-Null }
icacls $portalDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

Save-LocalMachineDpapiSecret -Secret $PortalApiToken -Path $PortalTokenPath
Write-Host "Saved DPAPI Portal API Token to: $PortalTokenPath" -ForegroundColor Green

if ($WebhookSecretPath.EndsWith('.dpapi', [System.StringComparison]::OrdinalIgnoreCase)) {
    Save-LocalMachineDpapiSecret -Secret $WebhookSecret -Path $WebhookSecretPath -ExtraReadAccount $CollectorAccount
    Write-Host "Saved DPAPI Webhook Secret to: $WebhookSecretPath (ACL: SYSTEM/Admins:F, ${CollectorAccount}:R)" -ForegroundColor Green
} else {
    $secDir = Split-Path $WebhookSecretPath -Parent
    if (-not (Test-Path $secDir)) { New-Item -ItemType Directory -Path $secDir -Force | Out-Null }
    $WebhookSecret | Export-Clixml -Path $WebhookSecretPath -Force
    Write-Host "Saved Clixml Webhook Secret to: $WebhookSecretPath" -ForegroundColor Green
}
