<#
.SYNOPSIS
    Stores the PostgreSQL itmonitor_portal password using Windows DPAPI (LocalMachine)
    with NTFS permissions locked strictly to SYSTEM and Administrators.
.DESCRIPTION
    Run in an elevated PowerShell prompt on MON-SERVER (10.0.0.10).
    Prompts securely for the itmonitor_portal PostgreSQL password, encrypts it via
    CryptProtectData (DPAPI LocalMachine), writes pgpass_portal.dpapi with strict ACLs,
    and verifies connectivity (SELECT 1;) using itmonitor_portal.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = 'C:\ProactiveMonitor\portal\portal_config.json',
    [System.Security.SecureString]$Password,
    [switch]$SkipDbTest
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $ConfigPath)) {
    $fallback = 'C:\ProactiveMonitor\portal\portal_config.example.json'
    if (Test-Path $fallback) { $ConfigPath = $fallback } else { throw "Config not found: $ConfigPath" }
}

$cfg = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$dpapiPath = $cfg.Database.PasswordDpapiFile
if (-not $dpapiPath) {
    $dpapiPath = 'C:\ProactiveMonitor\portal\secrets\pgpass_portal.dpapi'
}

$secretDir = Split-Path $dpapiPath -Parent
if (-not (Test-Path $secretDir)) {
    New-Item -ItemType Directory -Path $secretDir -Force | Out-Null
}
icacls $secretDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

if (-not $Password) {
    $Password = Read-Host -Prompt "Enter PostgreSQL password for role '$($cfg.Database.Username)'" -AsSecureString
}
if (-not $Password -or $Password.Length -eq 0) {
    throw 'Empty password supplied; aborted.'
}

Add-Type -AssemblyName System.Security

$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
try {
    $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    $plainBytes = [System.Text.Encoding]::UTF8.GetBytes($plain)
    $protectedBytes = [System.Security.Cryptography.ProtectedData]::Protect(
        $plainBytes,
        $null,
        [System.Security.Cryptography.DataProtectionScope]::LocalMachine
    )
    [System.IO.File]::WriteAllBytes($dpapiPath, $protectedBytes)
    icacls $dpapiPath /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:F" "BUILTIN\Administrators:F" | Out-Null
    Write-Host "DPAPI credential saved to: $dpapiPath" -ForegroundColor Green

    if (-not $SkipDbTest) {
        $psql = 'C:\Program Files\PostgreSQL\16\bin\psql.exe'
        if (-not (Test-Path $psql)) { throw "psql.exe not found at $psql" }
        $env:PGPASSWORD = $plain
        $env:PGCONNECT_TIMEOUT = '5'
        try {
            $out = 'SELECT 1;' | & $psql -h $cfg.Database.Host -p $cfg.Database.Port -U $cfg.Database.Username -d $cfg.Database.DatabaseName -v ON_ERROR_STOP=1 -w -q -t -A 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "PostgreSQL connection test failed ($LASTEXITCODE): $out"
            }
            Write-Host 'PostgreSQL connection verification succeeded (itmonitor_portal -> ok).' -ForegroundColor Green
        } finally {
            Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
            Remove-Item Env:\PGCONNECT_TIMEOUT -ErrorAction SilentlyContinue
        }
    }
} finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    $plain = $null
}
