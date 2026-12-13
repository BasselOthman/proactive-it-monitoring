<#
.SYNOPSIS
    Tests Ping and WinRM connectivity from MON-SERVER (10.0.0.10) to pilot PCs.
.EXAMPLE
    .\Test-WinRMPilot.ps1 -Computers @('WORKSTATION-08', 'WORKSTATION-01')
.EXAMPLE
    $cred = Get-Credential 'CORP\svc_itmonitor'
    .\Test-WinRMPilot.ps1 -Computers @('WORKSTATION-08', 'WORKSTATION-01') -Credential $cred
#>
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Computers,

    [Parameter(Mandatory = $false)]
    [System.Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'

foreach ($pc in $Computers) {
    Write-Host "`n==========================================" -ForegroundColor Cyan
    Write-Host "Testing: $pc" -ForegroundColor Cyan

    # 1. ICMP Ping check (Windows Firewall may block ICMP by default, so still check TCP 5985)
    $pingOk = Test-Connection -ComputerName $pc -Count 1 -Quiet -ErrorAction SilentlyContinue
    if ($pingOk) {
        Write-Host "  [OK] Ping succeeded." -ForegroundColor Green
    } else {
        Write-Host "  [WARN] Ping failed (ICMP may be blocked by firewall); checking TCP 5985 anyway..." -ForegroundColor Yellow
    }

    # 2. TCP 5985 (WinRM HTTP) check
    $tcpTest = Test-NetConnection -ComputerName $pc -Port 5985 -InformationLevel Quiet -WarningAction SilentlyContinue
    if (-not $tcpTest) {
        if (-not $pingOk) {
            Write-Host "  [OFFLINE] Both Ping and TCP 5985 failed. Device may be powered off, asleep, or disconnected." -ForegroundColor Red
        } else {
            Write-Host "  [BLOCKED] Ping works, but TCP 5985 (WinRM) is unreachable. Check GPO firewall rule and WinRM service." -ForegroundColor Yellow
        }
        continue
    }
    Write-Host "  [OK] TCP 5985 (WinRM) port is open." -ForegroundColor Green

    # 3. Remote PowerShell / CIM / Spooler read-only check
    try {
        $invokeParams = @{
            ComputerName = $pc
            ScriptBlock  = {
                $os = Get-CimInstance -ClassName Win32_OperatingSystem
                $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'"
                $spooler = Get-Service -Name Spooler
                [pscustomobject]@{
                    Computer      = $env:COMPUTERNAME
                    OS            = $os.Caption
                    FreeRAM_GB    = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
                    TotalRAM_GB   = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
                    C_Free_Pct    = if ($disk.Size -gt 0) { [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) } else { $null }
                    SpoolerStatus = $spooler.Status.ToString()
                }
            }
        }
        if ($Credential) {
            $invokeParams['Credential'] = $Credential
        }

        $result = Invoke-Command @invokeParams
        Write-Host "  [OK] WinRM query succeeded:" -ForegroundColor Green
        $result | Format-List
    } catch {
        Write-Host "  [ERROR] TCP 5985 is open, but WinRM query failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}
