<#
.SYNOPSIS
    Stores the PostgreSQL itmonitor_app password using Windows DPAPI scoped to the executing account.
.DESCRIPTION
    Run this script AS CORP\svc_itmonitor on MON-SERVER (10.0.0.10) so that Windows DPAPI
    encrypts the credential exclusively for CORP\svc_itmonitor on that host.
    Passwords are never written to logs, source code, or plaintext config files.
.EXAMPLE
    .\Set-MonitorDbCredential.ps1
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$OutputPath,
    [System.Security.SecureString]$Password,
    [switch]$SkipDbTest
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot -Parent
if (-not $ConfigPath) {
    $liveConfig = Join-Path $projectRoot 'config\monitoring.config.json'
    $exConfig   = Join-Path $projectRoot 'config\monitoring.config.example.json'
    $ConfigPath = if (Test-Path $liveConfig) { $liveConfig } else { $exConfig }
}

$config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
if (-not $OutputPath) {
    $OutputPath = if ($config.Database.PSObject.Properties['PasswordFile'] -and $config.Database.PasswordFile) {
        $config.Database.PasswordFile
    } else {
        Join-Path $projectRoot 'secrets\pgpass_itmonitor.xml'
    }
}

$currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
Write-Host "Current Windows identity: $currentIdentity" -ForegroundColor Cyan
if ($currentIdentity -notmatch 'svc_itmonitor$') {
    Write-Warning "DPAPI credentials are bound to the current Windows user ($currentIdentity). Ensure this runs as CORP\svc_itmonitor for scheduled task execution."
}

$secretDir = Split-Path $OutputPath -Parent
if ($secretDir -and -not (Test-Path $secretDir)) {
    New-Item -ItemType Directory -Path $secretDir -Force | Out-Null
}

if (-not $Password) {
    $Password = Read-Host -Prompt "Enter PostgreSQL password for role '$($config.Database.Username)'" -AsSecureString
}
if (-not $Password -or $Password.Length -eq 0) {
    throw 'Empty password supplied; aborted.'
}

$cred = New-Object System.Management.Automation.PSCredential($config.Database.Username, $Password)
$cred | Export-Clixml -Path $OutputPath
Write-Host "DPAPI credential saved to: $OutputPath" -ForegroundColor Green

if (-not $SkipDbTest) {
    if (-not (Test-Path $config.Database.PsqlPath)) {
        throw "psql.exe not found at $($config.Database.PsqlPath)"
    }
    $loaded = Import-Clixml -Path $OutputPath
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($loaded.Password)
    try {
        $env:PGPASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        $env:PGCONNECT_TIMEOUT = '5'
        $testOut = 'SELECT 1;' | & $config.Database.PsqlPath `
            -h $config.Database.Host `
            -p $config.Database.Port `
            -U $config.Database.Username `
            -d $config.Database.DatabaseName `
            -v ON_ERROR_STOP=1 -w -q -t -A 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "PostgreSQL connection test failed ($LASTEXITCODE): $testOut"
        }
        Write-Host 'PostgreSQL connection verification succeeded (SELECT 1 -> ok).' -ForegroundColor Green
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
        Remove-Item Env:\PGCONNECT_TIMEOUT -ErrorAction SilentlyContinue
    }
}
