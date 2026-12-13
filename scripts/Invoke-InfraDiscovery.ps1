<#
.SYNOPSIS
    Read-only infrastructure discovery script for the Proactive IT Monitoring System.
.DESCRIPTION
    Collects Active Directory domain/OU/computer inventory, server OS details,
    WinRM status, Windows Firewall profile settings, PowerShell version, and
    relevant local services (PostgreSQL, Spooler, etc.) without modifying anything.
    Run this as Administrator on the Windows Server 2019 (e.g., 10.0.0.10).
#>

$ErrorActionPreference = 'Continue'
$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$reportPath = Join-Path -Path $PSScriptRoot -ChildPath "DiscoveryReport_$timestamp.txt"

$output = & {
    Write-Output "===== DISCOVERY TIMESTAMP ====="
    Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'

    Write-Output "`n===== POWERSHELL VERSION ====="
    $PSVersionTable | Format-Table -AutoSize

    Write-Output "`n===== SERVER INFORMATION ====="
    Get-CimInstance -ClassName Win32_OperatingSystem |
        Select-Object CSName, Caption, Version, BuildNumber, LastBootUpTime |
        Format-List

    Write-Output "`n===== NETWORK CONFIGURATION (IPv4) ====="
    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -ne '127.0.0.1' } |
        Select-Object InterfaceAlias, IPAddress, PrefixLength |
        Format-Table -AutoSize

    Write-Output "`n===== WINRM STATUS ====="
    Get-Service -Name WinRM | Select-Object Name, Status, StartType | Format-Table -AutoSize

    Write-Output "`n===== FIREWALL PROFILES ====="
    Get-NetFirewallProfile |
        Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction |
        Format-Table -AutoSize

    Write-Output "`n===== RELEVANT LOCAL SERVICES ====="
    Get-Service |
        Where-Object { $_.Name -match 'postgres|n8n|spooler|w32time|winrm|it|desk|report' } |
        Select-Object Name, DisplayName, Status, StartType |
        Format-Table -AutoSize

    Write-Output "`n===== ACTIVE DIRECTORY MODULE CHECK ====="
    $adModule = Get-Module -ListAvailable -Name ActiveDirectory
    if ($adModule) {
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        Write-Output "ActiveDirectory module loaded."

        Write-Output "`n===== DOMAIN INFORMATION ====="
        try {
            Get-ADDomain |
                Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator |
                Format-List
        } catch {
            Write-Output "Failed to query Get-ADDomain: $($_.Exception.Message)"
        }

        Write-Output "`n===== ORGANIZATIONAL UNITS (OUs) ====="
        try {
            Get-ADOrganizationalUnit -Filter * |
                Select-Object Name, DistinguishedName |
                Format-Table -AutoSize
        } catch {
            Write-Output "Failed to query OUs: $($_.Exception.Message)"
        }

        Write-Output "`n===== DOMAIN COMPUTERS ====="
        try {
            Get-ADComputer -Filter * -Properties OperatingSystem, OperatingSystemVersion, Enabled, DNSHostName, LastLogonDate |
                Sort-Object Name |
                Select-Object Name, Enabled, OperatingSystem, LastLogonDate, DistinguishedName |
                Format-Table -AutoSize
        } catch {
            Write-Output "Failed to query AD computers: $($_.Exception.Message)"
        }
    } else {
        Write-Output "ActiveDirectory PowerShell module is NOT installed on this machine."
        Write-Output "Computer Domain Role (Win32_ComputerSystem):"
        Get-CimInstance -ClassName Win32_ComputerSystem |
            Select-Object Name, Domain, PartOfDomain, DomainRole |
            Format-List
    }
} 2>&1 | Out-String -Width 200

$output | Tee-Object -FilePath $reportPath
Write-Host "`nReport saved to: $reportPath" -ForegroundColor Green
