# Isolated Pester 3.4.0 test suite for Invoke-ProactiveMonitor.ps1
# Zero production PostgreSQL connections, zero WinRM calls, zero workstation impact.

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts\Invoke-ProactiveMonitor.ps1'
. $scriptPath

function New-MockWinEvent {
    param(
        [string]$ProviderName,
        [int]$Id,
        $TimeCreated,
        $RecordId = 1001,
        [string]$Message = 'Synthetic test event message',
        [bool]$OmitTimeCreated = $false
    )
    if ($OmitTimeCreated) {
        return [pscustomobject]@{
            LogName      = 'System'
            ProviderName = $ProviderName
            Id           = $Id
            RecordId     = $RecordId
            Message      = $Message
        }
    }
    return [pscustomobject]@{
        LogName      = 'System'
        ProviderName = $ProviderName
        Id           = $Id
        RecordId     = $RecordId
        TimeCreated  = $TimeCreated
        Message      = $Message
    }
}

function New-TestMonitorConfig {
    return [pscustomobject]@{
        Database = [pscustomobject]@{ Enabled = $false }
        N8n = [pscustomobject]@{ Enabled = $false; WebhookUrl = 'http://127.0.0.1/unused'; TimeoutSeconds = 2 }
        Schedule = [pscustomobject]@{
            ShiftStartLocal = '08:00'
            ShiftEndLocal   = '17:00'
            ShiftDays       = @('Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday')
            OpenWorkstationOfflineIncidents = $false
        }
        Thresholds = [pscustomobject]@{
            CpuWarnPercent       = 90
            RamWarnPercent       = 90
            DiskWarnPercent      = 85
            DiskCritPercent      = 92
            SpoolerStuckMinutes  = 3
            AlertRenotifyMinutes = 60
        }
        AutoRemediation = [pscustomobject]@{
            Enabled                    = $false
            CooldownMinutes            = 30
            AllowedWorkstationServices = @('Spooler')
            AllowedServerServices      = @()
            NeverTouchServices         = @('postgresql-x64-16', 'NTDS', 'DNS', 'ADWS', 'Netlogon')
        }
    }
}

function New-AuthorizedSpoolerTestConfig {
    $cfg = New-TestMonitorConfig
    $cfg.AutoRemediation.Enabled = $true
    $cfg.AutoRemediation | Add-Member -MemberType NoteProperty -Name 'PolicyOverrides' -Value ([pscustomobject]@{
        'REM-SVC-START-SPOOLER' = [pscustomobject]@{
            safety_classification = 'APPROVED_AUTONOMOUS'
            is_enabled            = $true
        }
    })
    return $cfg
}

Describe 'Proactive Monitor - Predictive Checks & Clock-Skew Guards' {
    $refUtc = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
    $refLocal = $refUtc.ToLocalTime()

    It 'Sets explicit StartTime, EndTime (+2m tolerance), LogName, and MaxEvents on event query' {
        $script:capturedFilter = $null
        $script:capturedMax = $null
        $reader = {
            param($filter, $maxEvents)
            $script:capturedFilter = $filter
            $script:capturedMax = $maxEvents
            return @()
        }

        $res = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $refUtc $reader
        $script:capturedFilter['LogName'] | Should Be 'System'
        $script:capturedFilter['StartTime'] | Should Be $refUtc.AddMinutes(-15).ToLocalTime()
        $script:capturedFilter['EndTime'] | Should Be $refUtc.AddMinutes(2).ToLocalTime()
        $script:capturedMax | Should Be 25
        $res.PredictiveSignals.Count | Should Be 0
    }

    It 'Detects all six predictive and crash signal types with exact severity levels' {
        $events = @(
            (New-MockWinEvent -ProviderName 'stornvme' -Id 129 -RecordId 101 -TimeCreated $refLocal.AddMinutes(-3) -Message 'RaidPort0 reset'),
            (New-MockWinEvent -ProviderName 'Microsoft-Windows-Kernel-Processor-Power' -Id 37 -RecordId 102 -TimeCreated $refLocal.AddMinutes(-4) -Message 'Thermal limit'),
            (New-MockWinEvent -ProviderName 'Microsoft-Windows-Resource-Exhaustion-Detector' -Id 2004 -RecordId 103 -TimeCreated $refLocal.AddMinutes(-5) -Message 'Low virtual memory'),
            (New-MockWinEvent -ProviderName 'Display' -Id 4101 -RecordId 104 -TimeCreated $refLocal.AddMinutes(-2) -Message 'TDR recovered'),
            (New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 105 -TimeCreated $refLocal.AddMinutes(-6) -Message 'Bugcheck reboot'),
            (New-MockWinEvent -ProviderName 'Microsoft-Windows-Kernel-Power' -Id 41 -RecordId 106 -TimeCreated $refLocal.AddMinutes(-6) -Message 'Unexpected power loss')
        )
        $reader = { param($f, $m) return $events }

        $res = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $refUtc $reader
        $res.PredictiveSignals.Count | Should Be 6

        $byType = @{}
        foreach ($s in $res.PredictiveSignals) { $byType[$s.Type] = $s }

        $byType['precrash_disk_io'].Severity          | Should Be 'warning'
        $byType['precrash_thermal_throttle'].Severity | Should Be 'warning'
        $byType['precrash_memory_low'].Severity       | Should Be 'warning'
        $byType['precrash_gpu_hang'].Severity         | Should Be 'warning'
        $byType['unexpected_bsod'].Severity           | Should Be 'critical'
        $byType['unexpected_power_loss'].Severity     | Should Be 'warning'
    }

    It 'Rejects unrelated providers that share overlapping event IDs' {
        $events = @(
            (New-MockWinEvent -ProviderName 'Service Control Manager' -Id 7 -RecordId 201 -TimeCreated $refLocal.AddMinutes(-2)),
            (New-MockWinEvent -ProviderName 'Microsoft-Windows-Security-Auditing' -Id 1001 -RecordId 202 -TimeCreated $refLocal.AddMinutes(-2)),
            (New-MockWinEvent -ProviderName 'Application Error' -Id 41 -RecordId 203 -TimeCreated $refLocal.AddMinutes(-2))
        )
        $reader = { param($f, $m) return $events }

        $res = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $refUtc $reader
        $res.PredictiveSignals.Count | Should Be 0
    }

    It 'Rejects future-dated events more than 2 minutes ahead of collector time while accepting minor +1m skew' {
        $events = @(
            (New-MockWinEvent -ProviderName 'Microsoft-Windows-Kernel-Power' -Id 41 -RecordId 301 -TimeCreated $refLocal.AddDays(13) -Message 'WORKSTATION-05 skewed event'),
            (New-MockWinEvent -ProviderName 'Microsoft-Windows-Kernel-Power' -Id 41 -RecordId 302 -TimeCreated $refLocal.AddMinutes(3) -Message 'Slightly over +2m skew'),
            (New-MockWinEvent -ProviderName 'Display' -Id 4101 -RecordId 303 -TimeCreated $refLocal.AddMinutes(1) -Message 'Acceptable +1m clock drift')
        )
        $reader = { param($f, $m) return $events }

        $res = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $refUtc $reader
        $res.PredictiveSignals.Count | Should Be 1
        $res.PredictiveSignals[0].Type | Should Be 'precrash_gpu_hang'
        $res.PredictiveSignals[0].RecordId | Should Be 303
    }

    It 'Safely skips events with null or missing TimeCreated without crashing' {
        $events = @(
            (New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 401 -TimeCreated $null),
            (New-MockWinEvent -ProviderName 'Display' -Id 4101 -RecordId 402 -OmitTimeCreated $true),
            (New-MockWinEvent -ProviderName 'Ntfs' -Id 55 -RecordId 403 -TimeCreated $refLocal.AddMinutes(-1))
        )
        $reader = { param($f, $m) return $events }

        $res = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $refUtc $reader
        $res.PredictiveSignals.Count | Should Be 1
        $res.PredictiveSignals[0].Type | Should Be 'precrash_disk_io'
        $res.PredictiveSignals[0].RecordId | Should Be 403
    }
}

Describe 'Proactive Monitor - Repeated Event Deduplication Across Cycles' {
    It 'Does not count the same event twice across consecutive cycles even if incident is resolved/acknowledged' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100
        $cache = @{}
        $script:openedCalls = @()

        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType, $Severity, $Summary, $Details)
            $script:openedCalls += [pscustomobject]@{ Type = $IncidentType; Severity = $Severity; Details = $Details }
            return 100
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $reader = {
            param($f, $m)
            return @(
                (New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 5001 -TimeCreated $t0.AddMinutes(-2).ToLocalTime() -Message 'Single crash')
            )
        }

        # Cycle 1 at t0: should detect and open 1 incident
        $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 $reader
        Evaluate-HealthMetrics -DeviceId 10 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t0
        @($script:openedCalls | Where-Object { $_.Type -eq 'unexpected_bsod' }).Count | Should Be 1

        # Cycle 2 at t0 + 5m: Get-WinEvent still sees RecordId 5001 in 15m lookback -> must NOT re-report
        $t1 = $t0.AddMinutes(5)
        $m2 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t1 $reader
        Evaluate-HealthMetrics -DeviceId 10 -Metrics $m2 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t1
        @($script:openedCalls | Where-Object { $_.Type -eq 'unexpected_bsod' }).Count | Should Be 1
    }

    It 'Preserves legitimate separate events that share the same Event ID' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100
        $cache = @{}
        $script:openedCalls = @()

        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType, $Severity, $Summary, $Details)
            $script:openedCalls += [pscustomobject]@{ Type = $IncidentType; Count = $Details['count_in_window']; RecordId = $Details['record_id'] }
            return 101
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $ev1 = New-MockWinEvent -ProviderName 'stornvme' -Id 129 -RecordId 6001 -TimeCreated $t0.AddMinutes(-4).ToLocalTime() -Message 'Reset #1'
        $ev2 = New-MockWinEvent -ProviderName 'stornvme' -Id 129 -RecordId 6002 -TimeCreated $t0.AddMinutes(-1).ToLocalTime() -Message 'Reset #2'

        $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 { param($f, $m) return @($ev1) }
        Evaluate-HealthMetrics -DeviceId 11 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t0

        # Cycle 2 has BOTH old ev1 and legitimate new ev2: only ev2 should be counted
        $t1 = $t0.AddMinutes(5)
        $m2 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t1 { param($f, $m) return @($ev1, $ev2) }
        Evaluate-HealthMetrics -DeviceId 11 -Metrics $m2 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t1

        $diskCalls = @($script:openedCalls | Where-Object { $_.Type -eq 'precrash_disk_io' })
        $diskCalls.Count | Should Be 2
        $diskCalls[0].RecordId | Should Be 6001
        $diskCalls[1].RecordId | Should Be 6002
        $diskCalls[1].Count | Should Be 1
    }

    It 'Persists and prunes the predictive event cache across runs in an isolated temp path' {
        $tmpCache = Join-Path $env:TEMP ("proactive_test_cache_{0}.json" -f [guid]::NewGuid().ToString('N'))
        try {
            $nowUtc = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
            $c = @{
                'HOSTA|System|BugCheck|1001|1|2026-12-09T06:55:00.0000000Z' = $nowUtc.AddMinutes(-5).ToString('o')
                'HOSTA|System|BugCheck|1001|0|2026-12-07T01:00:00.0000000Z' = $nowUtc.AddDays(-2).ToString('o')
            }
            Save-PredictiveEventCache -CachePath $tmpCache -Cache $c -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            $loaded = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            $loaded.ContainsKey('HOSTA|System|BugCheck|1001|1|2026-12-09T06:55:00.0000000Z') | Should Be $true
            $loaded.ContainsKey('HOSTA|System|BugCheck|1001|0|2026-12-07T01:00:00.0000000Z') | Should Be $false
        } finally {
            Remove-Item -Path $tmpCache -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Handles first-run missing cache and suppresses re-detection after incident is acknowledged or resolved' {
        $tmpCache = Join-Path $env:TEMP ("proactive_firstrun_{0}.json" -f [guid]::NewGuid().ToString('N'))
        try {
            $cfg = New-TestMonitorConfig
            $cfg.Thresholds.CpuWarnPercent  = 100
            $cfg.Thresholds.RamWarnPercent  = 100
            $cfg.Thresholds.DiskWarnPercent = 100
            $cfg.Thresholds.DiskCritPercent = 100

            $script:dbIncidentStatus = $null
            $script:openCount = 0

            Mock Open-OrUpdateIncident {
                param($DeviceId, $ComputerName, $Department, $IncidentType, $Severity, $Summary, $Details)
                $script:dbIncidentStatus = 'open'
                $script:openCount++
                return 555
            }
            Mock Resolve-Incident { }
            Mock Save-DeviceMetrics { }

            $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
            $ev = New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 7001 -TimeCreated $t0.AddMinutes(-3).ToLocalTime() -Message 'Crash prior to ack'
            $reader = { param($f, $m) return @($ev) }

            # Run 1: missing cache file on disk -> empty cache -> opens incident once and persists cache
            $cache1 = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $t0 -RetentionMinutes 1440
            $cache1.Count | Should Be 0
            $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 $reader
            Evaluate-HealthMetrics -DeviceId 20 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
                -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
                -Credential $null -LogFile $null -SeenEventCache $cache1 -ReferenceTimeUtc $t0
            Save-PredictiveEventCache -CachePath $tmpCache -Cache $cache1 -ReferenceTimeUtc $t0 -RetentionMinutes 1440
            $script:openCount | Should Be 1

            # Operator acknowledges, then resolves the incident before next cycle
            $script:dbIncidentStatus = 'acknowledged'
            $t1 = $t0.AddMinutes(5)
            $cache2 = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $t1 -RetentionMinutes 1440
            $m2 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t1 $reader
            Evaluate-HealthMetrics -DeviceId 20 -Metrics $m2 -DeviceType 'workstation' -Department 'IT' `
                -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
                -Credential $null -LogFile $null -SeenEventCache $cache2 -ReferenceTimeUtc $t1
            $script:openCount | Should Be 1

            $script:dbIncidentStatus = 'resolved'
            $t2 = $t0.AddMinutes(10)
            $cache3 = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $t2 -RetentionMinutes 1440
            $m3 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t2 $reader
            Evaluate-HealthMetrics -DeviceId 20 -Metrics $m3 -DeviceType 'workstation' -Department 'IT' `
                -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
                -Credential $null -LogFile $null -SeenEventCache $cache3 -ReferenceTimeUtc $t2
            $script:openCount | Should Be 1
            $script:dbIncidentStatus | Should Be 'resolved'
        } finally {
            Remove-Item -Path $tmpCache, "$tmpCache.tmp" -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Recovers gracefully from corrupted or zero-byte cache JSON without crashing' {
        $tmpCache = Join-Path $env:TEMP ("proactive_corrupt_{0}.json" -f [guid]::NewGuid().ToString('N'))
        try {
            $nowUtc = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
            '{corrupted-json:::' | Set-Content -Path $tmpCache -Encoding UTF8 -Force
            $c1 = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            $c1.Count | Should Be 0

            [System.IO.File]::WriteAllText($tmpCache, '')
            $c2 = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            $c2.Count | Should Be 0
        } finally {
            Remove-Item -Path $tmpCache -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Preserves intact main cache when a leftover interrupted .tmp file exists' {
        $tmpCache = Join-Path $env:TEMP ("proactive_interrupted_{0}.json" -f [guid]::NewGuid().ToString('N'))
        $tmpPart  = "$tmpCache.tmp"
        try {
            $nowUtc = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
            $goodKey = 'HOSTB|System|Display|4101|88|2026-12-09T06:57:00.0000000Z'
            Save-PredictiveEventCache -CachePath $tmpCache -Cache @{ $goodKey = $nowUtc.AddMinutes(-2).ToString('o') } -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            # Simulate crash mid-write leaving truncated .tmp behind
            '{"HOSTB|partial' | Set-Content -Path $tmpPart -Encoding UTF8 -Force

            $loaded = Get-PredictiveEventCache -CachePath $tmpCache -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            $loaded.ContainsKey($goodKey) | Should Be $true
        } finally {
            Remove-Item -Path $tmpCache, $tmpPart -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Surfaces cache write failure cleanly when destination path is unwritable' {
        $nowUtc = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $badDir = Join-Path $env:TEMP ("proactive_file_as_dir_{0}" -f [guid]::NewGuid().ToString('N'))
        'blocking-file' | Set-Content -Path $badDir -Encoding UTF8 -Force
        try {
            $badPath = Join-Path $badDir 'predictive_seen_events.json'
            $threw = $false
            try {
                Save-PredictiveEventCache -CachePath $badPath -Cache @{ 'k' = $nowUtc.ToString('o') } -ReferenceTimeUtc $nowUtc -RetentionMinutes 1440
            } catch {
                $threw = $true
            }
            $threw | Should Be $true
        } finally {
            Remove-Item -Path $badDir -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Proactive Monitor - Existing Severity & Safe Remediation Guardrails' {
    It 'Classifies disk_high warning vs critical and enforces AutoRemediation disabled & NeverTouchServices' {
        $cfg = New-TestMonitorConfig
        $script:incidents = @()

        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType, $Severity, $Summary, $Details)
            $script:incidents += [pscustomobject]@{ Type = $IncidentType; Severity = $Severity }
            return 200
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $metrics = [pscustomobject]@{
            ComputerName      = 'TEST-PC'
            CpuPct            = 12.0
            RamUsedPct        = 55.0
            CDiskUsedPct      = 93.0
            SpoolerStatus     = 'Running'
            PrintJobCount     = 0
            StuckPrintJobs    = 0
            StoppedServices   = @()
            PredictiveSignals = @()
        }

        Evaluate-HealthMetrics -DeviceId 99 -Metrics $metrics -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null

        $script:incidents.Count | Should Be 1
        $script:incidents[0].Type | Should Be 'disk_high'
        $script:incidents[0].Severity | Should Be 'critical'

        $rem1 = Invoke-SafeRemediation -DeviceId 99 -ComputerName 'TEST-PC' -DeviceType 'workstation' `
            -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null
        $rem1.Attempted | Should Be $false

        $cfg.AutoRemediation.Enabled = $true
        $rem2 = Invoke-SafeRemediation -DeviceId 1 -ComputerName 'MON-SERVER' -DeviceType 'server' `
            -ServiceName 'postgresql-x64-16' -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null
        $rem2.Attempted | Should Be $false
        $rem2.Status | Should Be 'blocked'
        $rem2.ReasonCode | Should Be 'server_never_touch'

        $cfg = New-AuthorizedSpoolerTestConfig
        $rem3 = Invoke-SafeRemediation -DeviceId 99 -ComputerName 'TEST-PC' -DeviceType 'workstation' `
            -ServiceName 'postgresql-x64-16' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null
        $rem3.Attempted | Should Be $false
        $rem3.Status | Should Be 'blocked'
        $rem3.ReasonCode | Should Be 'never_touch_service'
        $rem3.FailureReason | Should Be 'Blocked: postgresql-x64-16 is in NeverTouchServices'
    }
}

Describe 'Proactive Monitor - Phase 6.1 Predictive Cache Commit & Baseline Recovery' {
    It 'Does not commit event to cache on DB failure and retries successfully on next cycle' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100

        $cache = @{}
        $script:failMode = $true
        $script:dbWrites = 0

        Mock Open-OrUpdateIncident {
            if ($script:failMode) { throw 'Transient PostgreSQL timeout' }
            $script:dbWrites++
            return 901
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $ev = New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 8101 -TimeCreated $t0.AddMinutes(-2).ToLocalTime() -Message 'DB fail test'
        $reader = { param($f, $m) return @($ev) }

        # Cycle 1: DB fails -> cache must remain empty
        $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 $reader
        Evaluate-HealthMetrics -DeviceId 30 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t0
        $cache.Count | Should Be 0
        $script:dbWrites | Should Be 0

        # Cycle 2: DB recovers -> event is retried, persists, and commits to cache
        $script:failMode = $false
        $t1 = $t0.AddMinutes(5)
        $m2 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t1 $reader
        Evaluate-HealthMetrics -DeviceId 30 -Metrics $m2 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t1
        $script:dbWrites | Should Be 1
        $cache.Count | Should Be 1

        # Cycle 3: Committed event is skipped
        $t2 = $t0.AddMinutes(10)
        $m3 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t2 $reader
        Evaluate-HealthMetrics -DeviceId 30 -Metrics $m3 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t2
        $script:dbWrites | Should Be 1
    }

    It 'Commits succeeded predictive event while leaving failed predictive event uncommitted when mixed in one cycle' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100

        $cache = @{}
        $script:calls = @()

        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType)
            if ($IncidentType -eq 'unexpected_bsod') { throw 'Simulated DB write failure on BSOD' }
            $script:calls += $IncidentType
            return 902
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $evOk   = New-MockWinEvent -ProviderName 'stornvme' -Id 129 -RecordId 8201 -TimeCreated $t0.AddMinutes(-3).ToLocalTime() -Message 'Disk reset'
        $evFail = New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 8202 -TimeCreated $t0.AddMinutes(-2).ToLocalTime() -Message 'BSOD'
        $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 { param($f, $m) return @($evOk, $evFail) }

        Evaluate-HealthMetrics -DeviceId 31 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -ReferenceTimeUtc $t0

        $script:calls.Count | Should Be 1
        $script:calls[0] | Should Be 'precrash_disk_io'
        $cache.Count | Should Be 1
        @($cache.Keys | Where-Object { $_ -like '*|stornvme|129|*' }).Count | Should Be 1
        @($cache.Keys | Where-Object { $_ -like '*|BugCheck|1001|*' }).Count | Should Be 0
    }

    It 'Prevents first-run reopening of open, acknowledged, and resolved historical events while detecting genuine new events' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100

        $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $baselines = @{
            '40|precrash_disk_io'    = [pscustomobject]@{ Status = 'open';         LastEventAtUtc = $t0.AddMinutes(-5); RecordId = '9001'; LastDetectedAtUtc = $t0.AddMinutes(-5) }
            '40|precrash_gpu_hang'   = [pscustomobject]@{ Status = 'acknowledged'; LastEventAtUtc = $t0.AddMinutes(-6); RecordId = '9002'; LastDetectedAtUtc = $t0.AddMinutes(-6) }
            '40|unexpected_bsod'     = [pscustomobject]@{ Status = 'resolved';     LastEventAtUtc = $t0.AddMinutes(-7); RecordId = '9003'; LastDetectedAtUtc = $t0.AddMinutes(-7) }
        }

        $cache = @{}
        $script:emitted = @()
        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType, $Severity, $Summary, $Details)
            $script:emitted += [pscustomobject]@{ Type = $IncidentType; RecordId = $Details['record_id'] }
            return 903
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $events = @(
            (New-MockWinEvent -ProviderName 'stornvme' -Id 129  -RecordId 9001 -TimeCreated $t0.AddMinutes(-5).ToLocalTime() -Message 'Existing open'),
            (New-MockWinEvent -ProviderName 'Display'  -Id 4101 -RecordId 9002 -TimeCreated $t0.AddMinutes(-6).ToLocalTime() -Message 'Existing ack'),
            (New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 9003 -TimeCreated $t0.AddMinutes(-7).ToLocalTime() -Message 'Existing resolved'),
            (New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 9004 -TimeCreated $t0.AddMinutes(-1).ToLocalTime() -Message 'Genuine new BSOD')
        )

        $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 { param($f, $m) return $events }
        Evaluate-HealthMetrics -DeviceId 40 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -IncidentBaselines $baselines -ReferenceTimeUtc $t0

        $script:emitted.Count | Should Be 1
        $script:emitted[0].Type | Should Be 'unexpected_bsod'
        $script:emitted[0].RecordId | Should Be 9004
    }

    It 'Applies fail-safe MinEventTimeUtc cutoff during corrupted cache recovery without DB baselines' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100

        $t0 = [datetime]::new(2026, 12, 9, 7, 0, 0, [System.DateTimeKind]::Utc)
        $cache = @{}
        $script:emitted = @()
        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType)
            $script:emitted += $IncidentType
            return 904
        }
        Mock Resolve-Incident { }
        Mock Save-DeviceMetrics { }

        $oldEvent = New-MockWinEvent -ProviderName 'BugCheck' -Id 1001 -RecordId 9101 -TimeCreated $t0.AddMinutes(-10).ToLocalTime()
        $m1 = & $HealthCheckScriptBlock @() 3 $true 15 25 $true $t0 { param($f, $m) return @($oldEvent) }
        Evaluate-HealthMetrics -DeviceId 41 -Metrics $m1 -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -SeenEventCache $cache -MinEventTimeUtc $t0 -ReferenceTimeUtc $t0

        $script:emitted.Count | Should Be 0
        $cache.Count | Should Be 1
    }
}

Describe 'Proactive Monitor - Phase 7 Safe Auto-Fix Engine (Isolated Mocks)' {
    It 'Blocks DC, Disabled service, DB kill-switch off, and simulates DryRun cleanly' {
        $cfg = New-AuthorizedSpoolerTestConfig

        # 1. Domain controller blocked
        $rDc = Invoke-ApprovedRemediation -DeviceId 2 -IncidentId 10 -ComputerName 'DC' -DeviceType 'dc' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null
        $rDc.Status | Should Be 'blocked'

        # 2. DB master switch disabled blocks execution
        Mock Get-DbRemediationMasterSwitch { return $false }
        Mock Save-RemediationLog { return 1L }
        $rDbOff = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 11 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null
        $rDbOff.Status | Should Be 'blocked'

        # 3. Service with StartType=Disabled is blocked pre-execution
        Mock Get-DbRemediationMasterSwitch { return $true }
        $probeDisabled = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Disabled'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $rDis = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 12 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeDisabled
        $rDis.Status | Should Be 'blocked'
        $rDis.ReasonCode | Should Be 'service_disabled'

        # 4. DryRun evaluates eligibility & pre-check without executing start
        $script:startCalled = $false
        $probeStopped = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $startFn = { param($c,$s,$l,$cr,$cfg) $script:startCalled = $true; return 'started' }
        $rDry = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 13 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $true `
            -Credential $null -LogFile $null -TargetServiceProbe $probeStopped -TargetServiceStart $startFn
        $rDry.Status | Should Be 'dry_run'
        $rDry.IsDryRun | Should Be $true
        $script:startCalled | Should Be $false
    }

    It 'Enforces duplicate-execution protection and cooldown' {
        $cfg = New-AuthorizedSpoolerTestConfig
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $true; Reason = 'Skipped: 30-min cooldown active for Spooler' } }

        $probeStopped = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $script:startCalled = $false
        $startFn = { param($c,$s,$l,$cr,$cfg) $script:startCalled = $true; return 'started' }

        $rCd = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 14 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeStopped -TargetServiceStart $startFn
        $rCd.Status | Should Be 'skipped'
        $rCd.Attempted | Should Be $false
        $script:startCalled | Should Be $false
    }

    It 'Distinguishes verification success from verification_failed when service remains stopped after start' {
        $cfg = New-AuthorizedSpoolerTestConfig
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        Mock Save-RemediationLog { return 501L }

        # Case A: Pre=Stopped -> Start -> Post=Running => succeeded
        $script:probeCountA = 0
        $probeSuccess = {
            param($c,$s,$l,$cr,$cfg)
            $script:probeCountA++
            if ($script:probeCountA -eq 1) { return [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
            return [pscustomobject]@{ Exists=$true; Status='Running'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' }
        }
        $startFn = { param($c,$s,$l,$cr,$cfg) return 'Start-Service completed' }

        $rOk = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 15 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeSuccess -TargetServiceStart $startFn
        $rOk.Status | Should Be 'succeeded'
        $rOk.Success | Should Be $true
        $rOk.AuditRecorded | Should Be $true

        # Case B: Pre=Stopped -> Start throws nothing -> Post=Stopped => verification_failed (NOT succeeded)
        $probeStillStopped = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $rVerFail = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 16 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeStillStopped -TargetServiceStart $startFn
        $rVerFail.Status | Should Be 'verification_failed'
        $rVerFail.Success | Should Be $false
    }

    It 'Aborts execution when audit start DB write fails and flags failure when final audit update fails' {
        $cfg = New-AuthorizedSpoolerTestConfig
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }

        $probeStopped = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $script:startCalled = $false
        $startFn = { param($c,$s,$l,$cr,$cfg) $script:startCalled = $true; return 'Start-Service completed' }

        # Case A: Pre-execution Save-RemediationLog ('running') throws -> must abort BEFORE calling startFn
        Mock Save-RemediationLog { throw 'DB audit lock failure' }
        $rAbort = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 17 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeStopped -TargetServiceStart $startFn
        $rAbort.Status | Should Be 'failed'
        $rAbort.Success | Should Be $false
        $rAbort.AuditRecorded | Should Be $false
        $script:startCalled | Should Be $false

        # Case B: 'running' lock succeeds, execution + verify succeed, final audit update fails -> Success must be $false & AuditRecorded $false
        $script:saveCalls = 0
        Mock Save-RemediationLog {
            $script:saveCalls++
            if ($script:saveCalls -eq 1) { return 701L }
            throw 'Final audit update failed'
        }
        $script:probeCountB = 0
        $probeOk = {
            param($c,$s,$l,$cr,$cfg)
            $script:probeCountB++
            if ($script:probeCountB -eq 1) { return [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
            return [pscustomobject]@{ Exists=$true; Status='Running'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' }
        }
        $rFinalFail = Invoke-ApprovedRemediation -DeviceId 3 -IncidentId 18 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeOk -TargetServiceStart $startFn
        $rFinalFail.Success | Should Be $false
        $rFinalFail.AuditRecorded | Should Be $false
    }
}

Describe 'Proactive Monitor - Phase 8.1 Mandatory Server Protection & Classification Safety' {
    It 'Permanently excludes MON-SERVER, DC, IPs 10.0.0.10/10.0.0.5, and all servers even if allowlists are overridden' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        # Attempt worst-case config override: allow Spooler on servers, clear NeverTouchServices, spoof DeviceType='workstation'
        $cfg.AutoRemediation.AllowedServerServices = @('Spooler', 'WinRM')
        $cfg.AutoRemediation.AllowedWorkstationServices = @('Spooler', 'WinRM')
        $cfg.AutoRemediation.NeverTouchServices = @()

        $script:auditRows = @()
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        Mock Save-RemediationLog {
            param($DeviceId, $IncidentId, $RemediationId, $ActionName, $TargetName, $Status, $FailureReason)
            $script:auditRows += [pscustomobject]@{ DeviceId = $DeviceId; Status = $Status; Reason = $FailureReason }
            return [long]($script:auditRows.Count + 100)
        }

        $script:remoteExecuted = $false
        $clientProbe = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $startFn = { param($c,$s,$l,$cr,$cfg) $script:remoteExecuted = $true; return 'started' }

        $cases = @(
            @{ Id = 1; Name = 'MON-SERVER'; Type = 'server'; Ip = '10.0.0.10'; Os = 'Windows Server 2019 Datacenter Evaluation' },
            @{ Id = 1; Name = 'MON-SERVER'; Type = 'workstation'; Ip = '10.0.0.10'; Os = 'Windows 11 Pro' },
            @{ Id = 1; Name = 'ALIAS-HOST'; Type = 'workstation'; Ip = '10.0.0.10'; Os = 'Windows 11 Pro' },
            @{ Id = 2; Name = 'DC'; Type = 'dc'; Ip = '10.0.0.5'; Os = 'Windows Server 2019 Standard' },
            @{ Id = 2; Name = 'DC-01.corp.example.com'; Type = 'workstation'; Ip = '10.0.0.5'; Os = 'Windows 11 Pro' },
            @{ Id = 2; Name = '10.0.0.5'; Type = 'workstation'; Ip = $null; Os = 'Windows 11 Pro' },
            @{ Id = 50; Name = 'ERP-SRV01'; Type = 'server'; Ip = '10.0.0.25'; Os = 'Windows Server 2022 Standard' },
            @{ Id = 51; Name = 'FILESRV-MISLABELED'; Type = 'workstation'; Ip = '10.0.0.26'; Os = 'Microsoft Windows Server 2019 Standard' }
        )

        foreach ($tc in $cases) {
            $res = Invoke-ApprovedRemediation -DeviceId $tc.Id -IncidentId 99 -ComputerName $tc.Name -DeviceType $tc.Type `
                -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -IpAddress $tc.Ip -DbOsName $tc.Os `
                -TargetServiceProbe $clientProbe -TargetServiceStart $startFn

            $res.Status | Should Be 'blocked'
            $res.Attempted | Should Be $false
            $res.Success | Should Be $false
            $res.ReasonCode | Should Be 'server_never_touch'
            ($res.FailureReason -like 'server_never_touch:*') | Should Be $true
            $res.AuditRecorded | Should Be $true
        }

        $script:remoteExecuted | Should Be $false
        $script:auditRows.Count | Should Be $cases.Count
        @($script:auditRows | Where-Object { $_.Status -eq 'blocked' -and $_.Reason -like 'server_never_touch:*' }).Count | Should Be $cases.Count
        (Get-ApprovedRemediationSpec -IncidentType 'service_stopped:Spooler' -TargetName 'Spooler' -DeviceType 'server') | Should Be $null
        (Get-ApprovedRemediationSpec -IncidentType 'service_stopped:Spooler' -TargetName 'Spooler' -DeviceType 'dc') | Should Be $null
    }

    It 'Blocks a server whose hostname is NOT on any exclusion list and whose DB device_type was misclassified as workstation via live OS probe' {
        $cfg = New-AuthorizedSpoolerTestConfig
        $cfg.AutoRemediation.AllowedServerServices = @('Spooler')

        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        Mock Save-RemediationLog { return 888L }

        $script:startCalled = $false
        $serverProbe = {
            param($c,$s,$l,$cr,$cfg)
            return [pscustomobject]@{
                Exists           = $true
                Status           = 'Stopped'
                StartType        = 'Automatic'
                ProductType      = 'ServerNT'
                InstallationType = 'Server'
                OsName           = 'Microsoft Windows Server 2022 Standard'
            }
        }
        $startFn = { param($c,$s,$l,$cr,$cfg) $script:startCalled = $true; return 'started' }

        $res = Invoke-ApprovedRemediation -DeviceId 77 -IncidentId 201 -ComputerName 'UNLISTED-APP02' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -IpAddress '10.0.0.22' `
            -TargetServiceProbe $serverProbe -TargetServiceStart $startFn

        $res.Status | Should Be 'blocked'
        $res.ReasonCode | Should Be 'server_never_touch'
        ($res.FailureReason -like 'server_never_touch:*') | Should Be $true
        $res.AuditRecorded | Should Be $true
        $script:startCalled | Should Be $false
    }

    It 'Fails closed with unknown_device_type for missing, unknown, or unverified device classifications' {
        $cfg = New-AuthorizedSpoolerTestConfig
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        Mock Save-RemediationLog { return 889L }

        $script:startCalled = $false
        $startFn = { param($c,$s,$l,$cr,$cfg) $script:startCalled = $true; return 'started' }
        $clientProbe = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $unverifiedProbe = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic' } }

        foreach ($badType in @($null, '', 'unknown', 'appliance', 'printer')) {
            $r = Invoke-ApprovedRemediation -DeviceId 80 -IncidentId 202 -ComputerName 'MYSTERY-HOST' -DeviceType $badType `
                -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $clientProbe -TargetServiceStart $startFn
            $r.Status | Should Be 'blocked'
            $r.ReasonCode | Should Be 'unknown_device_type'
            ($r.FailureReason -like 'unknown_device_type:*') | Should Be $true
        }

        # Valid DB device_type='workstation' but live probe fails to verify OS ProductType/InstallationType -> fail closed!
        $rUnverified = Invoke-ApprovedRemediation -DeviceId 81 -IncidentId 203 -ComputerName 'AMBIGUOUS-PC' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $unverifiedProbe -TargetServiceStart $startFn
        $rUnverified.Status | Should Be 'blocked'
        $rUnverified.ReasonCode | Should Be 'unknown_device_type'
        $script:startCalled | Should Be $false
    }
}

Describe 'Proactive Monitor - Phase 8.1 End-to-End Remediation Integration Workflow (Simulated DB)' {
    It 'Executes full 11-step workflow across success, verification_failed, duplicate, interrupted lock, DB failure, and Spooler StuckJobs guard' {
        $cfg = New-AuthorizedSpoolerTestConfig

        # In-memory simulated PostgreSQL state backing Invoke-MonitorSql
        $script:simDb = @{
            Available          = $true
            RemediationEnabled = 'true'
            RichAudit          = $true
            NextIncId          = 100
            NextLogId          = 1000
            Incidents          = @{}
            RemLogs            = @()
        }

        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if (-not $IsDbActive) { return $null }
            if (-not $script:simDb.Available) { throw 'Simulated PostgreSQL connection refused' }

            $s = $Sql.Trim()
            if ($s -match 'FROM information_schema\.columns') {
                return @($(if ($script:simDb.RichAudit) { '4' } else { '0' }))
            }
            if ($s -match "setting_key = 'remediation_enabled'") {
                return @($script:simDb.RemediationEnabled)
            }
            if ($s -match 'INSERT INTO monitoring_incidents') {
                $script:simDb.NextIncId++
                $id = $script:simDb.NextIncId
                return @("$id|t|999999")
            }
            if ($s -match 'UPDATE monitoring_incidents SET last_notified_at') {
                return @()
            }
            if ($s -match 'UPDATE monitoring_incidents\s+SET status = ''resolved''') {
                return @()
            }
            if ($s -match 'INSERT INTO device_metrics') {
                if ($s -match 'UPDATE monitored_devices[\s\S]*WHERE id = (\d+)[\s\S]*RETURNING id') {
                    return @("$($Matches[1])")
                }
                return @()
            }
            if ($s -match 'FROM remediation_logs\s+WHERE device_id = (\d+)[\s\S]*executed_at >= NOW\(\)') {
                $did = [long]$Matches[1]
                $polFilter = if ($s -match "remediation_id = '([^']+)'") { $Matches[1] } else { $null }
                $tgtFilter = if ($s -match "target_name = '([^']+)'") { $Matches[1] } else { $null }
                $cnt = @($script:simDb.RemLogs | Where-Object {
                    $_.DeviceId -eq $did -and
                    ((($polFilter -and $_.RemediationId -eq $polFilter)) -or ($tgtFilter -and $_.TargetName -eq $tgtFilter)) -and
                    $_.Status -in @('running','succeeded','failed','verification_failed')
                }).Count
                return @("$cnt")
            }
            if ($s -match 'FROM remediation_logs\s+WHERE incident_id = (\d+)') {
                $iid = [long]$Matches[1]
                $polFilter = if ($s -match "remediation_id = '([^']+)'") { $Matches[1] } else { $null }
                $tgtFilter = if ($s -match "target_name = '([^']+)'") { $Matches[1] } else { $null }
                $cnt = @($script:simDb.RemLogs | Where-Object {
                    $_.IncidentId -eq $iid -and
                    ((($polFilter -and $_.RemediationId -eq $polFilter)) -or ($tgtFilter -and $_.TargetName -eq $tgtFilter)) -and
                    $_.Status -in @('running','succeeded','failed','verification_failed')
                }).Count
                return @("$cnt")
            }
            if ($s -match 'INSERT INTO remediation_logs') {
                # Simulate uq_remediation_running_device_target on status='running'
                if ($s -match "'running'") {
                    $didMatch = [regex]::Match($s, 'VALUES\s*\(\s*(\d+|NULL),\s*(\d+),')
                    if ($didMatch.Success) {
                        $did = [long]$didMatch.Groups[2].Value
                        $hasRunning = @($script:simDb.RemLogs | Where-Object { $_.DeviceId -eq $did -and $_.Status -eq 'running' }).Count -gt 0
                        if ($hasRunning) { throw 'duplicate key value violates unique constraint "uq_remediation_running_device_target"' }
                    }
                }
                $script:simDb.NextLogId++
                $lid = $script:simDb.NextLogId
                $mVals = [regex]::Match($s, "VALUES\s*\(\s*(\d+|NULL),\s*(\d+),\s*(NULL|'[^']*'),\s*'([^']*)',\s*'([^']*)',\s*'([^']*)'")
                $iid = if ($mVals.Groups[1].Value -eq 'NULL') { 0L } else { [long]$mVals.Groups[1].Value }
                $did = [long]$mVals.Groups[2].Value
                $rid = $mVals.Groups[3].Value.Trim("'")
                $tgt = $mVals.Groups[5].Value
                $st  = $mVals.Groups[6].Value
                $script:simDb.RemLogs += [pscustomobject]@{ Id = $lid; IncidentId = $iid; DeviceId = $did; RemediationId = $rid; TargetName = $tgt; Status = $st; FailureReason = $null; Stale = $false }
                return @("$lid")
            }
            if ($s -match '(?s)UPDATE remediation_logs\s+SET status = ''([^'']+)''.*WHERE id = (\d+)') {
                $newSt = $Matches[1]; $lid = [long]$Matches[2]
                $row = $script:simDb.RemLogs | Where-Object { $_.Id -eq $lid } | Select-Object -First 1
                if ($row) { $row.Status = $newSt; return @("$lid") }
                return @()
            }
            if ($s -match '(?s)UPDATE remediation_logs\s+SET status = ''failed''.*WHERE status = ''running''') {
                $recovered = @()
                foreach ($row in @($script:simDb.RemLogs | Where-Object { $_.Status -eq 'running' -and $_.Stale })) {
                    $row.Status = 'failed'
                    $row.FailureReason = 'interrupted'
                    $recovered += "$($row.Id)"
                }
                return $recovered
            }
            return @()
        }

        # 1. Verify Print Spooler restriction: Running + StuckPrintJobs > 0 opens incident but NEVER invokes remediation
        $metricsStuckRunning = [pscustomobject]@{
            ComputerName = 'WS-PRINT01'; OsName = 'Microsoft Windows 11 Pro'; ProductType = 'WinNT'; InstallationType = 'Client'
            CpuPct = 10.0; RamUsedPct = 40.0; CDiskUsedPct = 50.0
            SpoolerStatus = 'Running'; PrintJobCount = 2; StuckPrintJobs = 2
            StoppedServices = @(); PredictiveSignals = @()
        }
        Evaluate-HealthMetrics -DeviceId 10 -Metrics $metricsStuckRunning -DeviceType 'workstation' -Department 'Sales' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true
        $script:simDb.RemLogs.Count | Should Be 0

        # 2. Full successful remediation workflow (Stopped -> Start -> Verified Running -> Succeeded)
        $script:probeSeq = 0
        $probeSuccess = {
            param($c,$s,$l,$cr,$cfg)
            $script:probeSeq++
            if ($script:probeSeq -eq 1) { return [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
            return [pscustomobject]@{ Exists=$true; Status='Running'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' }
        }
        $startOk = { param($c,$s,$l,$cr,$cfg) return 'Start-Service completed' }

        $resOk = Invoke-ApprovedRemediation -DeviceId 11 -IncidentId 301 -ComputerName 'WS-FIN01' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $probeSuccess -TargetServiceStart $startOk
        $resOk.Status | Should Be 'succeeded'
        $resOk.Success | Should Be $true
        $resOk.AuditLogId | Should Be 1001
        ($script:simDb.RemLogs | Where-Object { $_.Id -eq 1001 }).Status | Should Be 'succeeded'

        # 3. Duplicate execution / cooldown blocks second attempt on same device/incident
        $script:dupStartCalled = $false
        $startGuard = { param($c,$s,$l,$cr,$cfg) $script:dupStartCalled = $true; return 'should not run' }
        $resDup = Invoke-ApprovedRemediation -DeviceId 11 -IncidentId 301 -ComputerName 'WS-FIN01' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $probeSuccess -TargetServiceStart $startGuard
        $resDup.Status | Should Be 'skipped'
        $script:dupStartCalled | Should Be $false

        # 4. Execution failure ('failed')
        $probeStopped = { param($c,$s,$l,$cr,$cfg) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $startThrows = { param($c,$s,$l,$cr,$cfg) throw 'Service did not respond to the start request in a timely fashion' }
        $resFail = Invoke-ApprovedRemediation -DeviceId 12 -IncidentId 302 -ComputerName 'WS-FIN02' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $probeStopped -TargetServiceStart $startThrows
        $resFail.Status | Should Be 'failed'
        $resFail.Success | Should Be $false
        ($script:simDb.RemLogs | Where-Object { $_.Id -eq $resFail.AuditLogId }).Status | Should Be 'failed'

        # 5. Interrupted stale 'running' lock recovery (concurrent protection + cleanup)
        $script:simDb.RemLogs += [pscustomobject]@{ Id = 9999; IncidentId = 303; DeviceId = 13; TargetName = 'Spooler'; Status = 'running'; FailureReason = $null; Stale = $true }
        $recovered = Resolve-StaleRemediationLocks -DbConfig $cfg.Database -IsDbActive $true -SupportsRichAudit $true -StaleMinutes 5
        $recovered | Should Be 1
        ($script:simDb.RemLogs | Where-Object { $_.Id -eq 9999 }).Status | Should Be 'failed'

        # 6. DB unavailable mid-remediation fails closed without executing remediation
        $script:simDb.Available = $false
        $script:dbDownStartCalled = $false
        $resDbDown = Invoke-ApprovedRemediation -DeviceId 14 -IncidentId 304 -ComputerName 'WS-FIN04' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $probeStopped `
            -TargetServiceStart { param($c,$s,$l,$cr,$cfg) $script:dbDownStartCalled = $true }
        $resDbDown.Status | Should Be 'blocked'
        $resDbDown.ReasonCode | Should Be 'db_check_failed'
        $script:dbDownStartCalled | Should Be $false

        # 7. Concurrent cycle active 'running' lock rejects duplicate execution at Step 9 before remote command
        $script:simDb.Available = $true
        $script:simDb.RemLogs += [pscustomobject]@{ Id = 10050; IncidentId = 305; DeviceId = 15; TargetName = 'Spooler'; Status = 'running'; FailureReason = $null; Stale = $false }
        $script:concStartCalled = $false
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        $resConc = Invoke-ApprovedRemediation -DeviceId 15 -IncidentId 306 -ComputerName 'WS-FIN05' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $probeStopped `
            -TargetServiceStart { param($c,$s,$l,$cr,$cfg) $script:concStartCalled = $true }
        $resConc.Status | Should Be 'failed'
        $resConc.ReasonCode | Should Be 'audit_lock_failed'
        $script:concStartCalled | Should Be $false
    }
}

Describe 'Proactive Monitor - Phase 8.1 Legacy 001 Schema Compatibility' {
    It 'Supports 001 legacy schema cooldown filtering without counting blocked/skipped/dry_run entries' {
        $cfg = New-TestMonitorConfig
        $script:legacyCapturedSqls = New-Object System.Collections.ArrayList
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            $null = $script:legacyCapturedSqls.Add($Sql)
            return @('0')
        }
        $cd = Test-RemediationCooldown -DeviceId 20 -IncidentId 401 -ServiceName 'Spooler' -CooldownMinutes 30 -MaxPerIncident 1 `
            -DbConfig $cfg.Database -IsDbActive $true -SupportsRichAudit $false
        $cd.Blocked | Should Be $false
        $script:legacyCapturedSqls.Count | Should Be 2
        ($script:legacyCapturedSqls[0] -match ([regex]::Escape('[blocked]%'))) | Should Be $true
        ($script:legacyCapturedSqls[1] -match ([regex]::Escape('[skipped]%'))) | Should Be $true
    }
}

Describe 'Proactive Monitor - Phase 9 Autonomous Policy Engine, Company-Wide Scope & Tamper Protection' {
    It 'Keeps REM-SVC-START-SPOOLER disabled pending review by default and executes automatically company-wide once authorized' {
        # 1. Default policy state: DISABLED_PENDING_REVIEW -> skipped without execution
        $cfgDefault = New-TestMonitorConfig
        $cfgDefault.AutoRemediation.Enabled = $true
        $script:defaultExecCalls = New-Object System.Collections.ArrayList
        $probeClient = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'; HasStartPermission=$true } }
        $startClient = { param($c,$s,$l,$cr,$cfg,$to) $null = $script:defaultExecCalls.Add($c); return 'Start-Service completed' }

        $rDef = Invoke-ApprovedRemediation -DeviceId 4 -IncidentId 601 -ComputerName 'WORKSTATION-06' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfgDefault -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeClient -TargetServiceStart $startClient
        $rDef.Status | Should Be 'skipped'
        $rDef.ReasonCode | Should Be 'policy_disabled'
        $script:defaultExecCalls.Count | Should Be 0

        # 2. One-time authorization -> autonomous execution across ALL verified Windows clients (no WORKSTATION-01-only restriction, no per-incident approval)
        $cfgAuth = New-AuthorizedSpoolerTestConfig
        $script:probeSeqMap = @{}
        $probeAuto = {
            param($c,$s,$l,$cr,$cfg,$to)
            if (-not $script:probeSeqMap.ContainsKey($c)) { $script:probeSeqMap[$c] = 0 }
            $script:probeSeqMap[$c]++
            $st = if ($script:probeSeqMap[$c] -eq 1) { 'Stopped' } else { 'Running' }
            return [pscustomobject]@{ Exists=$true; Status=$st; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'; HasStartPermission=$true }
        }

        foreach ($client in @(
            @{ Id = 4; Name = 'WORKSTATION-06'; Type = 'workstation' },
            @{ Id = 5; Name = 'WORKSTATION-07';     Type = 'workstation' },
            @{ Id = 6; Name = 'LAPTOP-01';   Type = 'laptop' }
        )) {
            $r = Invoke-ApprovedRemediation -DeviceId $client.Id -IncidentId (610 + $client.Id) -ComputerName $client.Name -DeviceType $client.Type `
                -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfgAuth -IsLocal $false -IsDbActive $false -IsDryRun $false `
                -Credential $null -LogFile $null -TargetServiceProbe $probeAuto -TargetServiceStart $startClient
            $r.Status | Should Be 'succeeded'
            $r.Success | Should Be $true
            $r.SafetyClassification | Should Be 'APPROVED_AUTONOMOUS'
        }
        $script:defaultExecCalls.Count | Should Be 3
        ($script:defaultExecCalls -contains 'WORKSTATION-06') | Should Be $true
        ($script:defaultExecCalls -contains 'WORKSTATION-07') | Should Be $true
        ($script:defaultExecCalls -contains 'LAPTOP-01') | Should Be $true

        # 3. Permanent server exclusion still blocks MON-SERVER & DC even when REM-SVC-START-SPOOLER is authorized company-wide
        $rTs = Invoke-ApprovedRemediation -DeviceId 1 -IncidentId 620 -ComputerName 'MON-SERVER' -DeviceType 'server' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfgAuth -IsLocal $true -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeAuto -TargetServiceStart $startClient
        $rTs.Status | Should Be 'blocked'
        $rTs.ReasonCode | Should Be 'server_never_touch'
        $script:defaultExecCalls.Count | Should Be 3
    }

    It 'Enforces DIAGNOSTIC_ONLY, PROHIBITED, missing policies, and fail-closed registry unavailability' {
        $cfg = New-AuthorizedSpoolerTestConfig
        $script:mutCalled = $false
        $probeClient = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'; HasStartPermission=$true } }
        $startMut = { param($c,$s,$l,$cr,$cfg,$to) $script:mutCalled = $true; return 'mutated' }

        # Diagnostic-only policy skips mutation cleanly
        $rDiag = Invoke-ApprovedRemediation -DeviceId 10 -IncidentId 701 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'disk_high' -ServiceName 'disk' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeClient -TargetServiceStart $startMut
        $rDiag.Status | Should Be 'skipped'
        $rDiag.ReasonCode | Should Be 'policy_diagnostic_only'

        # Prohibited policy blocks permanently
        foreach ($prohibType in @('terminate_process', 'reboot_device', 'clear_print_queue', 'delete_user_files', 'server_remediation')) {
            $rProhib = Invoke-ApprovedRemediation -DeviceId 10 -IncidentId 702 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
                -IncidentType $prohibType -ServiceName 'target' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
                -Credential $null -LogFile $null -TargetServiceProbe $probeClient -TargetServiceStart $startMut
            $rProhib.Status | Should Be 'blocked'
            $rProhib.ReasonCode | Should Be 'policy_prohibited'
        }

        # Missing policy skips safely
        $rMissing = Invoke-ApprovedRemediation -DeviceId 10 -IncidentId 703 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'unknown_custom_issue' -ServiceName 'none' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -TargetServiceProbe $probeClient -TargetServiceStart $startMut
        $rMissing.Status | Should Be 'skipped'
        $rMissing.ReasonCode | Should Be 'policy_missing'

        # Missing/corrupted policy registry fails closed
        $badPath = Join-Path $env:TEMP ("missing_policies_{0}.json" -f [guid]::NewGuid().ToString('N'))
        $rBadReg = Invoke-ApprovedRemediation -DeviceId 10 -IncidentId 704 -ComputerName 'WS-TEST' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -PolicyFilePath $badPath -TargetServiceProbe $probeClient -TargetServiceStart $startMut
        $rBadReg.Status | Should Be 'blocked'
        $rBadReg.ReasonCode | Should Be 'policy_registry_unavailable'
        $script:mutCalled | Should Be $false
    }

    It 'Blocks configuration tampering attempts and skips cleanly on insufficient service permissions' {
        $cfg = New-AuthorizedSpoolerTestConfig
        # Attempt config tampering: elevate PROHIB-PROC-TERMINATE & DIAG-DISK-PRESSURE
        $cfg.AutoRemediation.PolicyOverrides | Add-Member -MemberType NoteProperty -Name 'PROHIB-PROC-TERMINATE' -Value ([pscustomobject]@{
            safety_classification = 'APPROVED_AUTONOMOUS'; is_enabled = $true
        })
        $cfg.AutoRemediation.PolicyOverrides | Add-Member -MemberType NoteProperty -Name 'DIAG-DISK-PRESSURE' -Value ([pscustomobject]@{
            safety_classification = 'APPROVED_AUTONOMOUS'; is_enabled = $true
        })

        $reg = Get-RemediationPolicyRegistry -Config $cfg -IsDbActive $false -SupportsPolicyDb $false
        $reg.Valid | Should Be $true
        $reg.Policies['PROHIB-PROC-TERMINATE'].SafetyClassification | Should Be 'PROHIBITED'
        $reg.Policies['PROHIB-PROC-TERMINATE'].Enabled | Should Be $false
        $reg.Policies['PROHIB-PROC-TERMINATE'].TamperBlocked | Should Be $true
        $reg.Policies['DIAG-DISK-PRESSURE'].SafetyClassification | Should Be 'DIAGNOSTIC_ONLY'
        $reg.Policies['DIAG-DISK-PRESSURE'].TamperBlocked | Should Be $true

        # Pre-check insufficient SERVICE_START permission skips without attempting Start-Service
        $script:permStartCalled = $false
        $probeNoPerm = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'; HasStartPermission=$false } }
        $startGuard = { param($c,$s,$l,$cr,$cfg,$to) $script:permStartCalled = $true; return 'should not run' }
        $rNoPerm = Invoke-ApprovedRemediation -DeviceId 10 -IncidentId 710 -ComputerName 'WS-NOACL' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -PolicyRegistry $reg -TargetServiceProbe $probeNoPerm -TargetServiceStart $startGuard
        $rNoPerm.Status | Should Be 'skipped'
        $rNoPerm.ReasonCode | Should Be 'insufficient_permission'
        $script:permStartCalled | Should Be $false

        # Runtime Access is denied exception also records skipped/insufficient_permission cleanly
        $probeUnknownPerm = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; Status='Stopped'; StartType='Automatic'; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $startDenied = { param($c,$s,$l,$cr,$cfg,$to) throw 'Cannot open Spooler service on computer. Access is denied' }
        $rDenied = Invoke-ApprovedRemediation -DeviceId 10 -IncidentId 711 -ComputerName 'WS-DENIED' -DeviceType 'workstation' `
            -IncidentType 'spooler_issue' -ServiceName 'Spooler' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -PolicyRegistry $reg -TargetServiceProbe $probeUnknownPerm -TargetServiceStart $startDenied
        $rDenied.Status | Should Be 'skipped'
        $rDenied.ReasonCode | Should Be 'insufficient_permission'
    }

    It 'Executes and verifies monitoring-internal APPROVED_AUTONOMOUS self-heal policies cleanly' {
        $cfgOff = New-TestMonitorConfig
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $tmpDir = Join-Path $env:TEMP ("proactive_selfheal_{0}" -f [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        try {
            $cfg | Add-Member -MemberType NoteProperty -Name 'Execution' -Value ([pscustomobject]@{ LogDirectory = $tmpDir; LogRetentionDays = 14 }) -Force
            $cfgOff | Add-Member -MemberType NoteProperty -Name 'Execution' -Value ([pscustomobject]@{ LogDirectory = $tmpDir; LogRetentionDays = 14 }) -Force
            $cachePath = Join-Path $tmpDir 'predictive_seen_events.json'
            '{corrupt' | Set-Content -Path $cachePath -Encoding UTF8 -Force
            '{"partial":' | Set-Content -Path "$cachePath.tmp" -Encoding UTF8 -Force
            $oldLog = Join-Path $tmpDir 'monitor_20250101.log'
            'old' | Set-Content -Path $oldLog -Encoding UTF8 -Force
            (Get-Item $oldLog).LastWriteTime = (Get-Date).AddDays(-30)
            $unrelatedLog = Join-Path $tmpDir 'companion_app_keep.log'
            'keep' | Set-Content -Path $unrelatedLog -Encoding UTF8 -Force
            (Get-Item $unrelatedLog).LastWriteTime = (Get-Date).AddDays(-30)

            $reg = Get-RemediationPolicyRegistry -Config $cfg -IsDbActive $false -SupportsPolicyDb $false

            # Master switch OFF skips autonomous self-heal cleanly
            $rSkip = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-CACHE-SELFHEAL' -PolicyRegistry $reg -Config $cfgOff `
                -IsDbActive $false -IsDryRun $false -CachePath $cachePath -CacheState 'corrupted'
            $rSkip.Status | Should Be 'skipped'
            $rSkip.ReasonCode | Should Be 'config_disabled'

            # Cache self-heal quarantines corrupted cache, clears .tmp, and writes valid JSON
            $rCache = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-CACHE-SELFHEAL' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $false -IsDryRun $false -CachePath $cachePath -CacheState 'corrupted'
            $rCache.Status | Should Be 'succeeded'
            $rCache.Success | Should Be $true
            (Test-Path "$cachePath.tmp") | Should Be $false
            (Test-Path "$cachePath.corrupt.bak") | Should Be $true
            { (Get-Content $cachePath -Raw) | ConvertFrom-Json } | Should Not Throw

            # Log retention deletes only expired monitor_*.log inside approved dir, preserving unrelated files
            $rLogs = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-LOG-RETENTION-CLEANUP' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $false -IsDryRun $false
            $rLogs.Status | Should Be 'succeeded'
            $rLogs.Success | Should Be $true
            (Test-Path $oldLog) | Should Be $false
            (Test-Path $unrelatedLog) | Should Be $true

            # Path outside approved monitoring roots is strictly BLOCKED
            $cfgEscape = New-TestMonitorConfig
            $cfgEscape.AutoRemediation.Enabled = $true
            $cfgEscape | Add-Member -MemberType NoteProperty -Name 'Execution' -Value ([pscustomobject]@{ LogDirectory = 'C:\Windows\Temp'; LogRetentionDays = 14 }) -Force
            $rEsc = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-LOG-RETENTION-CLEANUP' -PolicyRegistry $reg -Config $cfgEscape `
                -IsDbActive $false -IsDryRun $false
            $rEsc.Status | Should Be 'blocked'
            $rEsc.ReasonCode | Should Be 'unapproved_log_directory'
        } finally {
            Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Handles real Invoke-MonitorSql unary-comma [string[]] returns cleanly in Start-MonitorRun and Get-DbRemediationMasterSwitch' {
        $cfg = New-TestMonitorConfig
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if ($Sql -match 'INSERT INTO monitor_runs') {
                [string[]]$outLines = @('293')
                return ,$outLines
            }
            if ($Sql -match 'remediation_enabled') {
                [string[]]$outLines = @('true')
                return ,$outLines
            }
            [string[]]$empty = @()
            return ,$empty
        }
        (Start-MonitorRun -DbConfig $cfg.Database -IsDbActive $true) | Should Be 293L
        (Get-DbRemediationMasterSwitch -DbConfig $cfg.Database -IsDbActive $true) | Should Be $true
        (Test-RemediationAuditSchema -DbConfig $cfg.Database -IsDbActive $true) | Should Be $false
    }

    It 'Detects stale DNS PTR mismatches safely and updates verified IP addresses in Save-DeviceMetrics' {
        $cfg = New-TestMonitorConfig
        $script:capturedSqls = @()
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            $script:capturedSqls += $Sql
            if ($Sql -match 'RETURNING id') {
                [string[]]$out = @('58')
                return ,$out
            }
            [string[]]$empty = @()
            return ,$empty
        }
        Mock Resolve-DnsName {
            param($Name, $Type)
            if ($Name -eq '127.0.0.1') {
                return [pscustomobject]@{ NameHost = 'OTHER-PC.corp.example.com' }
            }
            return $null
        }
        $reach = Test-TargetsReachability -ComputerNames @('127.0.0.1') -PingTimeoutMs 500 -TcpPort 65531 -TcpTimeoutMs 200
        $reach['127.0.0.1'].PingOk | Should Be $true
        $reach['127.0.0.1'].ResolvedIp | Should Be '127.0.0.1'
        $reach['127.0.0.1'].PtrHost | Should Be 'OTHER-PC.corp.example.com'
        $reach['127.0.0.1'].StaleDns | Should Be $true

        Save-DeviceMetrics -DeviceId 58 -LastStatus 'healthy' -PingOk $true -WinRmOk $true -CpuPct 10 -RamUsedPct 40 -DiskUsedPct 50 `
            -DbConfig $cfg.Database -IsDbActive $true -VerifiedIpAddress '10.0.0.23'
        ($script:capturedSqls[-1] -match "ip_address = '10\.0\.0\.23'::inet") | Should Be $true

        Save-DeviceMetrics -DeviceId 58 -LastStatus 'offline' -PingOk $false -WinRmOk $false `
            -DbConfig $cfg.Database -IsDbActive $true -VerifiedIpAddress '0.0.0.0'
        ($script:capturedSqls[-1] -match 'ip_address =') | Should Be $false

        Save-DeviceMetrics -DeviceId 58 -LastStatus 'offline' -PingOk $false -WinRmOk $false `
            -DbConfig $cfg.Database -IsDbActive $true -VerifiedIpAddress 'not-an-ip'
        ($script:capturedSqls[-1] -match 'ip_address =') | Should Be $false
    }
}

Describe 'Proactive Monitor - Phase 10 Autonomous Client Safe Remediation Catalogue' {
    It 'Cleans orphaned WER/monitoring temp files safely with active session, preserves new/evidence files, and verifies removal' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $werTmp = Join-Path $env:TEMP ("proactive_test_wer_{0}" -f [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $werTmp -Force | Out-Null
        try {
            $oldTmp = Join-Path $werTmp 'WER1001.tmp'
            $newTmp = Join-Path $werTmp 'WER1002.tmp'
            $dmpFile = Join-Path $werTmp 'crash.dmp'
            'old-wer-temp' | Set-Content -Path $oldTmp -Encoding UTF8 -Force
            'new-wer-temp' | Set-Content -Path $newTmp -Encoding UTF8 -Force
            'evidence-dmp' | Set-Content -Path $dmpFile -Encoding UTF8 -Force
            (Get-Item $oldTmp).LastWriteTime = (Get-Date).AddDays(-20)
            (Get-Item $newTmp).LastWriteTime = (Get-Date).AddDays(-2)
            (Get-Item $dmpFile).LastWriteTime = (Get-Date).AddDays(-30)

            Mock Get-DbRemediationMasterSwitch { return $true }
            Mock Test-DeviceHasOpenCrashIncident { return $false }
            Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
            $script:savedStatuses = @()
            Mock Save-RemediationLog {
                param($DeviceId, $IncidentId, $RemediationId, $ActionName, $TargetName, $Status, $UpdateLogId)
                $script:savedStatuses += $Status
                if ($UpdateLogId -gt 0) { return $UpdateLogId }
                return 901L
            }

            $localClientProbe = {
                param($c, $dir, $local, $cr, $cfg, $to)
                $files = @(Get-ChildItem -LiteralPath $dir -File -Force | Where-Object { $_.Name -match '\.tmp$' -and $_.LastWriteTime -lt (Get-Date).AddDays(-14) })
                return [pscustomobject]@{
                    Exists                 = $true
                    IsReparsePoint         = $false
                    InsufficientPermission = $false
                    ActiveUpdate           = $false
                    WerSvcRunning          = $false
                    ActiveUserSession      = $true
                    ActiveUserName         = 'CORP\jdoe'
                    CandidateCount         = $files.Count
                    CandidateFiles         = @($files | ForEach-Object { $_.Name })
                    TotalCandidateBytes    = [long](($files | Measure-Object Length -Sum).Sum)
                    LockedFilesSkipped     = 0
                    FreeBytes              = 5000000000L
                    ProductType            = 'WinNT'
                    InstallationType       = 'Client'
                    OsName                 = 'Microsoft Windows 11 Pro'
                }
            }
            $localClientClean = {
                param($c, $dir, $local, $cr, $cfg, $to)
                $files = @(Get-ChildItem -LiteralPath $dir -File -Force | Where-Object { $_.Name -match '\.tmp$' -and $_.LastWriteTime -lt (Get-Date).AddDays(-14) })
                $del = @(); $bytes = 0L
                foreach ($f in $files) { $bytes += $f.Length; $del += $f.Name; Remove-Item -LiteralPath $f.FullName -Force }
                return [pscustomobject]@{ DeletedCount=$del.Count; DeletedFiles=$del; BytesFreed=$bytes; LockedSkipped=0; InsufficientPermission=$false }
            }

            $res = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true `
                -TargetServiceProbe $localClientProbe -TargetServiceStart $localClientClean

            $res.Status | Should Be 'succeeded'
            $res.Success | Should Be $true
            $res.RemediationId | Should Be 'REM-CLIENT-WER-TEMP-CLEANUP'
            ($res.ExecutionResult -match 'WER1001\.tmp') | Should Be $true
            (Test-Path $oldTmp) | Should Be $false
            (Test-Path $newTmp) | Should Be $true
            (Test-Path $dmpFile) | Should Be $true
            ($script:savedStatuses -contains 'running') | Should Be $true
            ($script:savedStatuses -contains 'succeeded') | Should Be $true
        } finally {
            Remove-Item -Path $werTmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Blocks unapproved paths, reparse points, open crash incidents, active Windows Updates, locked files, insufficient perms, and failed verification' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        Mock Save-RemediationLog { param($UpdateLogId) if ($UpdateLogId -gt 0) { return $UpdateLogId }; return 902L }

        # 1. Unexpected/employee/dangerous paths strictly BLOCKED
        foreach ($badDir in @('C:\Users\jdoe\Desktop', 'C:\Windows\Temp', 'C:\Windows\Minidump', 'C:\Windows\SoftwareDistribution\Download', 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive')) {
            $rPath = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $badDir -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true
            $rPath.Status | Should Be 'blocked'
            $rPath.ReasonCode | Should Be 'unapproved_cleanup_path'
        }

        # 2. Open crash incident on WORKSTATION-03 (unexpected_bsod) blocks WER cleanup preserving evidence
        Mock Test-DeviceHasOpenCrashIncident { return $true }
        $rCrash = Invoke-ApprovedRemediation -DeviceId 58 -IncidentId 1570 -ComputerName 'WORKSTATION-03' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true
        $rCrash.Status | Should Be 'blocked'
        $rCrash.ReasonCode | Should Be 'crash_evidence_protected'

        # 3. Reparse point / symlink directory blocked
        Mock Test-DeviceHasOpenCrashIncident { return $false }
        $symProbe = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; IsReparsePoint=$true; ActiveUpdate=$false; WerSvcRunning=$false; CandidateCount=0; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $rSym = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $symProbe
        $rSym.Status | Should Be 'blocked'
        $rSym.ReasonCode | Should Be 'reparse_point_detected'

        # 4. Active Windows Update skips cleanly without interruption
        $updProbe = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; IsReparsePoint=$false; ActiveUpdate=$true; WerSvcRunning=$false; CandidateCount=2; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $rUpd = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $updProbe
        $rUpd.Status | Should Be 'skipped'
        $rUpd.ReasonCode | Should Be 'active_windows_update'

        # 5. Locked files skipped cleanly
        $lockProbe = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; IsReparsePoint=$false; ActiveUpdate=$false; WerSvcRunning=$false; CandidateCount=0; LockedFilesSkipped=2; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $rLock = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $lockProbe
        $rLock.Status | Should Be 'skipped'
        $rLock.ReasonCode | Should Be 'locked_files_skipped'

        # 6. Insufficient NTFS permissions skipped without ACL changes
        $permProbe = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; IsReparsePoint=$false; InsufficientPermission=$true; ActiveUpdate=$false; WerSvcRunning=$false; CandidateCount=0; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $rPerm = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $permProbe
        $rPerm.Status | Should Be 'skipped'
        $rPerm.ReasonCode | Should Be 'insufficient_permission'

        # 7. Verification failure caught if artifact still exists on post-probe
        $stubbornProbe = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ Exists=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$false; WerSvcRunning=$false; CandidateCount=1; CandidateFiles=@('stubborn.tmp'); LockedFilesSkipped=0; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro' } }
        $noopClean = { param($c,$s,$l,$cr,$cfg,$to) [pscustomobject]@{ DeletedCount=1; DeletedFiles=@('stubborn.tmp'); BytesFreed=1024L; LockedSkipped=0; InsufficientPermission=$false } }
        $rVFail = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $stubbornProbe -TargetServiceStart $noopClean
        $rVFail.Status | Should Be 'verification_failed'
        $rVFail.Success | Should Be $false

        # 8. Concurrent duplicate execution / unique lock abort & repeated cooldown skip
        Mock Save-RemediationLog { throw 'duplicate key value violates unique constraint "uq_remediation_running_device_target"' }
        $rDupLock = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -TargetServiceProbe $stubbornProbe -TargetServiceStart $noopClean
        $rDupLock.Status | Should Be 'failed'
        $rDupLock.ReasonCode | Should Be 'audit_lock_failed'

        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $true; Reason = 'Skipped: 60-min cooldown active for C:\ProgramData\Microsoft\Windows\WER\Temp' } }
        $rCd = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true
        $rCd.Status | Should Be 'skipped'
        $rCd.ReasonCode | Should Be 'cooldown_active'

        # 9. Server exclusion & DB unavailable still block client artifact policy
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        $rSrv = Invoke-ApprovedRemediation -DeviceId 1 -IncidentId 999 -ComputerName 'MON-SERVER' -DeviceType 'server' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $true -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true
        $rSrv.Status | Should Be 'blocked'
        $rSrv.ReasonCode | Should Be 'server_never_touch'

        Mock Get-DbRemediationMasterSwitch { throw 'DB connection refused' }
        $rDbDown = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true
        $rDbDown.Status | Should Be 'blocked'
        $rDbDown.ReasonCode | Should Be 'db_check_failed'
    }

    It 'Enforces Candidate C/D/E/F policies, WORKSTATION-04 GPO prohibition, incomplete cycle recovery, and stale DNS reconciliation' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $overrides = [pscustomobject]@{
            'PROHIB-WU-CACHE-RESET'       = [pscustomobject]@{ safety_classification = 'APPROVED_AUTONOMOUS'; is_enabled = $true }
            'PROHIB-TIME-SERVICE-MUTATION'= [pscustomobject]@{ safety_classification = 'APPROVED_AUTONOMOUS'; is_enabled = $true }
            'PROHIB-GPO-REMOTE-REFRESH'   = [pscustomobject]@{ safety_classification = 'APPROVED_AUTONOMOUS'; is_enabled = $true }
            'DIAG-WU-CACHE-HEALTH'        = [pscustomobject]@{ safety_classification = 'APPROVED_AUTONOMOUS'; is_enabled = $true }
        }
        $cfg.AutoRemediation | Add-Member -MemberType NoteProperty -Name 'PolicyOverrides' -Value $overrides -Force

        $reg = Get-RemediationPolicyRegistry -Config $cfg -IsDbActive $false -SupportsPolicyDb $false
        $reg.Policies['PROHIB-WU-CACHE-RESET'].SafetyClassification | Should Be 'PROHIBITED'
        $reg.Policies['PROHIB-WU-CACHE-RESET'].TamperBlocked | Should Be $true
        $reg.Policies['PROHIB-TIME-SERVICE-MUTATION'].SafetyClassification | Should Be 'PROHIBITED'
        $reg.Policies['PROHIB-GPO-REMOTE-REFRESH'].SafetyClassification | Should Be 'PROHIBITED'
        $reg.Policies['DIAG-WU-CACHE-HEALTH'].SafetyClassification | Should Be 'DIAGNOSTIC_ONLY'
        $reg.Policies['DIAG-WU-CACHE-HEALTH'].TamperBlocked | Should Be $true
        $reg.Policies['REM-CLIENT-DNS-FLUSH-PENDING'].SafetyClassification | Should Be 'DISABLED_PENDING_REVIEW'
        $reg.Policies['REM-CLIENT-DNS-FLUSH-PENDING'].Enabled | Should Be $false

        foreach ($prohibInc in @('wu_cache_reset', 'time_service_mutation', 'gpo_remote_refresh')) {
            $rp = Invoke-ApprovedRemediation -DeviceId 77 -IncidentId 801 -ComputerName 'WORKSTATION-04' -DeviceType 'workstation' `
                -IncidentType $prohibInc -ServiceName 'target' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
                -Credential $null -LogFile $null -PolicyRegistry $reg
            $rp.Status | Should Be 'blocked'
            $rp.ReasonCode | Should Be 'policy_prohibited'
        }

        $rDnsPending = Invoke-ApprovedRemediation -DeviceId 77 -IncidentId 802 -ComputerName 'WORKSTATION-04' -DeviceType 'workstation' `
            -IncidentType 'dns_flush_client' -ServiceName 'DnsClient' -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false `
            -Credential $null -LogFile $null -PolicyRegistry $reg
        $rDnsPending.Status | Should Be 'skipped'
        $rDnsPending.ReasonCode | Should Be 'policy_disabled'

        Mock Get-DbRemediationMasterSwitch { return $true }
        $script:cycleUpdated = $false
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if ($Sql -match 'monitoring_settings') {
                [string[]]$out = @('true')
                return ,$out
            }
            if ($Sql -match 'UPDATE monitor_runs') {
                $script:cycleUpdated = $true
                [string[]]$out = @('310')
                return ,$out
            }
            if ($Sql -match 'SELECT COUNT\(\*\) FROM monitor_runs') {
                [string[]]$out = @(if ($script:cycleUpdated) { '0' } else { '1' })
                return ,$out
            }
            if ($Sql -match 'FROM remediation_logs') {
                [string[]]$out = @('0')
                return ,$out
            }
            if ($Sql -match 'FROM monitoring_incidents') {
                [string[]]$out = @('0')
                return ,$out
            }
            if ($Sql -match 'INSERT INTO remediation_logs') {
                [string[]]$out = @('950')
                return ,$out
            }
            [string[]]$empty = @()
            return ,$empty
        }
        Mock Save-RemediationLog { param($UpdateLogId) if ($UpdateLogId -gt 0) { return $UpdateLogId }; return 950L }
        $rCycle = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-INCOMPLETE-CYCLE-RECOVERY' -PolicyRegistry $reg -Config $cfg `
            -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true -CurrentRunId 316L
        $rCycle.Status | Should Be 'succeeded'
        $rCycle.Success | Should Be $true

        $staleEvs = @(
            [pscustomobject]@{
                DeviceId = 58; ComputerName = 'WORKSTATION-03'; StaleIp = '10.0.0.23'; VerifiedOwner = 'workstation-05.corp.example.com'
                Method = 'PTR'; PtrVerified = $true; KerberosVerified = $false; ResolvedCount = 1; MetricsUpdated = $true; Error = $null
            }
        )
        $rStale = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-DNS-RECONCILE' -PolicyRegistry $reg -Config $cfg `
            -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true -StaleDnsCount 1 -StaleDnsEvents $staleEvs
        $rStale.Status | Should Be 'succeeded'
        $rStale.Success | Should Be $true
    }
}

Describe 'Proactive Monitor - Phase 11.1 Safety & Reliability Hardening' {
    It 'Scopes Test-RemediationCooldown and max_attempts_per_incident by policy_id so WER and MON cleanup do not block each other' {
        $cfg = New-TestMonitorConfig
        $script:cdRows = @(
            [pscustomobject]@{
                DeviceId = 35L; IncidentId = 298L; RemediationId = 'REM-CLIENT-WER-TEMP-CLEANUP'
                TargetName = 'C:\ProgramData\Microsoft\Windows\WER\Temp'; Status = 'succeeded'; FailureReason = $null; Recent = $true
            }
        )
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            $s = "$Sql"
            $targetPol = $null
            if ($s -match "remediation_id = '([^']+)'") { $targetPol = $Matches[1] }
            if ($s -match 'incident_id = (\d+)') {
                $incId = [long]$Matches[1]
                $cnt = @($script:cdRows | Where-Object {
                    $_.IncidentId -eq $incId -and
                    (-not $targetPol -or $_.RemediationId -eq $targetPol) -and
                    $_.Status -in @('running', 'succeeded', 'failed', 'verification_failed')
                }).Count
                [string[]]$out = @("$cnt")
                return ,$out
            }
            if ($s -match 'executed_at >= NOW\(\)') {
                $cnt = @($script:cdRows | Where-Object {
                    $_.Recent -and
                    (-not $targetPol -or $_.RemediationId -eq $targetPol) -and
                    ($_.Status -in @('running', 'succeeded', 'failed', 'verification_failed') -or ($_.Status -eq 'skipped' -and "$($_.FailureReason)" -like 'no_eligible_artifacts*'))
                }).Count
                [string[]]$out = @("$cnt")
                return ,$out
            }
            [string[]]$out = @('0')
            return ,$out
        }

        # WER already executed once on incident #298 -> blocked for WER, NOT for MON-ARTIFACT on the same incident #298
        $werCd = Test-RemediationCooldown -DeviceId 35 -IncidentId 298 -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' `
            -RemediationId 'REM-CLIENT-WER-TEMP-CLEANUP' -CooldownMinutes 60 -MaxPerIncident 1 `
            -DbConfig $cfg.Database -IsDbActive $true -SupportsRichAudit $true
        $werCd.Blocked | Should Be $true

        $monCd = Test-RemediationCooldown -DeviceId 35 -IncidentId 298 -ServiceName 'C:\ProgramData\ProactiveMonitor\Temp' `
            -RemediationId 'REM-CLIENT-MON-ARTIFACT-CLEANUP' -CooldownMinutes 60 -MaxPerIncident 1 `
            -DbConfig $cfg.Database -IsDbActive $true -SupportsRichAudit $true
        $monCd.Blocked | Should Be $false

        # When WER recorded no_eligible_artifacts (skipped), cooldown blocks repeated WinRM probes for 60m,
        # while max_attempts_per_incident does NOT count skipped toward execution allowance once cooldown expires
        $script:cdRows = @(
            [pscustomobject]@{
                DeviceId = 35L; IncidentId = 298L; RemediationId = 'REM-CLIENT-WER-TEMP-CLEANUP'
                TargetName = 'C:\ProgramData\Microsoft\Windows\WER\Temp'; Status = 'skipped'; FailureReason = 'no_eligible_artifacts: empty'; Recent = $true
            }
        )
        $skipCd = Test-RemediationCooldown -DeviceId 35 -IncidentId 298 -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' `
            -RemediationId 'REM-CLIENT-WER-TEMP-CLEANUP' -CooldownMinutes 60 -MaxPerIncident 1 `
            -DbConfig $cfg.Database -IsDbActive $true -SupportsRichAudit $true
        $skipCd.Blocked | Should Be $true

        $script:cdRows[0].Recent = $false
        $afterCd = Test-RemediationCooldown -DeviceId 35 -IncidentId 298 -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' `
            -RemediationId 'REM-CLIENT-WER-TEMP-CLEANUP' -CooldownMinutes 60 -MaxPerIncident 1 `
            -DbConfig $cfg.Database -IsDbActive $true -SupportsRichAudit $true
        $afterCd.Blocked | Should Be $false
    }

    It 'Records no_eligible_artifacts in remediation_logs and suppresses repeated WinRM probes within cooldown' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $werTmp = Join-Path $env:TEMP ("proactive_test_wer_{0}" -f [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $werTmp -Force | Out-Null
        try {
            $script:auditRows = @()
            $script:probeCalls = 0
            Mock Get-DbRemediationMasterSwitch { return $true }
            Mock Test-DeviceHasOpenCrashIncident { return $false }
            Mock Save-RemediationLog {
                param($DeviceId, $IncidentId, $RemediationId, $ActionName, $TargetName, $Status, $FailureReason)
                $script:auditRows += [pscustomobject]@{
                    DeviceId = $DeviceId; IncidentId = $IncidentId; RemediationId = $RemediationId
                    TargetName = $TargetName; Status = $Status; FailureReason = $FailureReason
                }
                return 801L
            }
            Mock Invoke-MonitorSql {
                param($DbConfig, $Sql, $IsDbActive)
                $s = "$Sql"
                if ($s -match 'executed_at >= NOW\(\)') {
                    $cnt = @($script:auditRows | Where-Object { $_.Status -eq 'skipped' -and "$($_.FailureReason)" -like 'no_eligible_artifacts*' }).Count
                    [string[]]$out = @("$cnt")
                    return ,$out
                }
                [string[]]$out = @('0')
                return ,$out
            }
            $emptyProbe = {
                param($c, $dir, $local, $cr, $cfg, $to)
                $script:probeCalls++
                return [pscustomobject]@{
                    Exists=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$false; WerSvcRunning=$false
                    CandidateCount=0; CandidateFiles=@(); PresentFiles=@(); LockedFilesSkipped=0
                    ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'
                }
            }

            # Cycle 1: probes once, records 'skipped' / 'no_eligible_artifacts'
            $r1 = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true `
                -TargetServiceProbe $emptyProbe
            $r1.Status | Should Be 'skipped'
            $r1.ReasonCode | Should Be 'no_eligible_artifacts'
            $script:probeCalls | Should Be 1
            $script:auditRows.Count | Should Be 1
            $script:auditRows[0].Status | Should Be 'skipped'
            ($script:auditRows[0].FailureReason -like 'no_eligible_artifacts*') | Should Be $true

            # Cycle 2 (within 60-min cooldown): blocked at Step 7 WITHOUT calling WinRM probe
            $r2 = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true `
                -TargetServiceProbe $emptyProbe
            $r2.Status | Should Be 'skipped'
            $r2.ReasonCode | Should Be 'cooldown_active'
            $script:probeCalls | Should Be 1
        } finally {
            Remove-Item -Path $werTmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Enforces 50-file cap, 100MB MON cap, TOCTOU protection, lock checks, and exact-file post-verification' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $werTmp = Join-Path $env:TEMP ("proactive_test_wer_{0}" -f [guid]::NewGuid().ToString('N'))
        $monTmp = Join-Path $env:TEMP ("proactive_test_mon_{0}" -f [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $werTmp -Force | Out-Null
        New-Item -ItemType Directory -Path $monTmp -Force | Out-Null
        try {
            Mock Get-DbRemediationMasterSwitch { return $true }
            Mock Test-DeviceHasOpenCrashIncident { return $false }
            Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
            Mock Save-RemediationLog { param($UpdateLogId) if ($UpdateLogId -gt 0) { return $UpdateLogId }; return 910L }
            Mock Get-Process -ParameterFilter { $Name -contains 'TrustedInstaller' } { return @() }
            Mock Get-Service -ParameterFilter { $Name -eq 'WerSvc' } { return [pscustomobject]@{ Name = 'WerSvc'; Status = 'Stopped' } }

            # 1. Create 52 eligible files in WER temp -> built-in probe/exec must cap at exactly 50 files
            for ($i = 1; $i -le 52; $i++) {
                $fp = Join-Path $werTmp ("WER{0:D3}.tmp" -f $i)
                'x' | Set-Content -Path $fp -Encoding UTF8 -Force
                (Get-Item $fp).LastWriteTime = (Get-Date).AddDays(-20)
            }
            $r50 = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WS-CAP50' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp -Config $cfg -IsLocal $true -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true
            $r50.Status | Should Be 'succeeded'
            $r50.Success | Should Be $true
            @(Get-ChildItem -LiteralPath $werTmp -File).Count | Should Be 2

            # 2. Enforce 100 MB cap for REM-CLIENT-MON-ARTIFACT-CLEANUP (105 MB sparse/large file skipped; small file deleted)
            $smallMon = Join-Path $monTmp 'proactive_small.tmp'
            $bigMon   = Join-Path $monTmp 'proactive_huge.tmp'
            'small' | Set-Content -Path $smallMon -Encoding UTF8 -Force
            $fsBig = [System.IO.File]::Create($bigMon)
            $fsBig.SetLength(105MB)
            $fsBig.Close(); $fsBig.Dispose()
            (Get-Item $smallMon).LastWriteTime = (Get-Date).AddDays(-3)
            (Get-Item $bigMon).LastWriteTime   = (Get-Date).AddDays(-3)

            $rMon = Invoke-ApprovedRemediation -DeviceId 36 -IncidentId 299 -ComputerName 'WS-CAP100' -DeviceType 'workstation' `
                -IncidentType 'client_mon_artifact' -ServiceName $monTmp -Config $cfg -IsLocal $true -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true
            $rMon.Status | Should Be 'succeeded'
            (Test-Path $smallMon) | Should Be $false
            (Test-Path $bigMon) | Should Be $true

            # 3. TOCTOU + exact post-verification: file becoming ineligible between probe and delete is NOT deleted;
            #    new aged file appearing right after execution does NOT cause false verification_failed!
            $werTmp2 = Join-Path $env:TEMP ("proactive_test_wer_{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $werTmp2 -Force | Out-Null
            try {
                $fKeep = Join-Path $werTmp2 'WER_KEEP_AGED.tmp'
                $fDel  = Join-Path $werTmp2 'WER_DEL_OK.tmp'
                'k' | Set-Content -Path $fKeep -Encoding UTF8 -Force
                'd' | Set-Content -Path $fDel  -Encoding UTF8 -Force
                (Get-Item $fKeep).LastWriteTime = (Get-Date).AddDays(-20)
                (Get-Item $fDel).LastWriteTime  = (Get-Date).AddDays(-20)

                $script:toctouSeq = 0
                $toctouProbe = {
                    param($c, $dir, $local, $cr, $cfg, $to)
                    $script:toctouSeq++
                    if ($script:toctouSeq -eq 1) {
                        # Pre-check returns both files; then simulate fKeep becoming recent (<14d) before execution
                        (Get-Item $fKeep).LastWriteTime = (Get-Date).AddDays(-1)
                        return [pscustomobject]@{
                            Exists=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$false; WerSvcRunning=$false
                            CandidateCount=2; CandidateFiles=@('WER_KEEP_AGED.tmp', 'WER_DEL_OK.tmp'); PresentFiles=@('WER_KEEP_AGED.tmp', 'WER_DEL_OK.tmp')
                            LockedFilesSkipped=0; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'
                        }
                    }
                    # Post-verification: simulate a NEW aged file arriving after deletion
                    $fLate = Join-Path $dir 'WER_LATE_NEW.tmp'
                    'late' | Set-Content -Path $fLate -Encoding UTF8 -Force
                    (Get-Item $fLate).LastWriteTime = (Get-Date).AddDays(-20)
                    $present = @(Get-ChildItem -LiteralPath $dir -File -Force | ForEach-Object { $_.Name })
                    return [pscustomobject]@{
                        Exists=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$false; WerSvcRunning=$false
                        CandidateCount=1; CandidateFiles=@('WER_LATE_NEW.tmp'); PresentFiles=$present
                        LockedFilesSkipped=0; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'
                    }
                }
                $rToctou = Invoke-ApprovedRemediation -DeviceId 37 -IncidentId 300 -ComputerName 'WS-TOCTOU' -DeviceType 'workstation' `
                    -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp2 -Config $cfg -IsLocal $true -IsDbActive $true -IsDryRun $false `
                    -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true `
                    -TargetServiceProbe $toctouProbe
                $rToctou.Status | Should Be 'succeeded'
                (Test-Path $fDel) | Should Be $false
                (Test-Path $fKeep) | Should Be $true
            } finally {
                Remove-Item -Path $werTmp2 -Recurse -Force -ErrorAction SilentlyContinue
            }

            # 4. Partial deletion / failed deletion is recorded accurately as failed (never silently succeeds)
            $stubProbe = {
                param($c,$dir,$l,$cr,$cfg,$to)
                [pscustomobject]@{
                    Exists=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$false; WerSvcRunning=$false
                    CandidateCount=2; CandidateFiles=@('a.tmp','b.tmp'); PresentFiles=@('b.tmp')
                    LockedFilesSkipped=0; ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'
                }
            }
            $partialClean = {
                param($c,$dir,$l,$cr,$cfg,$to)
                [pscustomobject]@{
                    AbortedReason=$null; DeletedCount=1; DeletedFiles=@('a.tmp'); FailedCount=1; FailedFiles=@('b.tmp')
                    BytesFreed=512L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false
                }
            }
            $rPart = Invoke-ApprovedRemediation -DeviceId 38 -IncidentId 301 -ComputerName 'WS-PARTIAL' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp -Config $cfg -IsLocal $true -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true `
                -TargetServiceProbe $stubProbe -TargetServiceStart $partialClean
            $rPart.Status | Should Be 'failed'
            $rPart.ReasonCode | Should Be 'partial_deletion_failed'
            $rPart.Success | Should Be $false

            # 5. Crash incident appearing between pre-check and execution aborts cleanup immediately before deletion
            $script:crashChecks = 0
            Mock Test-DeviceHasOpenCrashIncident {
                $script:crashChecks++
                return ($script:crashChecks -ge 2)
            }
            $script:crashStartRan = $false
            $rCrashLate = Invoke-ApprovedRemediation -DeviceId 39 -IncidentId 302 -ComputerName 'WS-CRASH' -DeviceType 'workstation' `
                -IncidentType 'disk_high_wer_temp' -ServiceName $werTmp -Config $cfg -IsLocal $true -IsDbActive $true -IsDryRun $false `
                -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true -AllowTempTestPath $true `
                -TargetServiceProbe $stubProbe -TargetServiceStart { $script:crashStartRan = $true }
            $rCrashLate.Status | Should Be 'blocked'
            $rCrashLate.ReasonCode | Should Be 'crash_evidence_protected'
            $script:crashStartRan | Should Be $false
        } finally {
            Remove-Item -Path $werTmp -Recurse -Force -ErrorAction SilentlyContinue
            Remove-Item -Path $monTmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Enforces strict stale DNS reconciliation verification and fails visibly on SQL errors or open alerts' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $reg = Get-RemediationPolicyRegistry -Config $cfg -IsDbActive $false -SupportsPolicyDb $false

        # 1. Missing PTR/Kerberos proof -> verification_failed (never hardcodes success)
        $rNoProof = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-DNS-RECONCILE' -PolicyRegistry $reg -Config $cfg `
            -IsDbActive $false -IsDryRun $false -StaleDnsCount 3 -StaleDnsEvents @()
        $rNoProof.Status | Should Be 'verification_failed'
        $rNoProof.Success | Should Be $false

        $goodEv = @(
            [pscustomobject]@{
                DeviceId = 58; ComputerName = 'WORKSTATION-03'; StaleIp = '10.0.0.23'; VerifiedOwner = 'workstation-05.corp.example.com'
                Method = 'PTR'; PtrVerified = $true; KerberosVerified = $false; ResolvedCount = 1; MetricsUpdated = $true; Error = $null
            }
        )

        # 2. Cooldown SQL failure -> failed / db_error (not swallowed!)
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if ($Sql -match 'monitoring_settings') { [string[]]$o = @('true'); return ,$o }
            if ($Sql -match 'FROM remediation_logs') { throw 'connection timeout' }
            if ($Sql -match 'INSERT INTO remediation_logs') { [string[]]$o = @('960'); return ,$o }
            [string[]]$e = @(); return ,$e
        }
        $rCdErr = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-DNS-RECONCILE' -PolicyRegistry $reg -Config $cfg `
            -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true -StaleDnsEvents $goodEv
        $rCdErr.Status | Should Be 'failed'
        $rCdErr.ReasonCode | Should Be 'db_error'
        $rCdErr.Success | Should Be $false

        # 3. Open winrm_blocked alert still present in DB -> verification_failed
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if ($Sql -match 'monitoring_settings') { [string[]]$o = @('true'); return ,$o }
            if ($Sql -match 'FROM remediation_logs') { [string[]]$o = @('0'); return ,$o }
            if ($Sql -match 'FROM monitoring_incidents') { [string[]]$o = @('1'); return ,$o }
            if ($Sql -match 'INSERT INTO remediation_logs') { [string[]]$o = @('961'); return ,$o }
            [string[]]$e = @(); return ,$e
        }
        $rOpen = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-DNS-RECONCILE' -PolicyRegistry $reg -Config $cfg `
            -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true -StaleDnsEvents $goodEv
        $rOpen.Status | Should Be 'verification_failed'
        $rOpen.Success | Should Be $false

        # 4. Incident verification SQL error -> failed / db_error
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if ($Sql -match 'monitoring_settings') { [string[]]$o = @('true'); return ,$o }
            if ($Sql -match 'FROM remediation_logs') { [string[]]$o = @('0'); return ,$o }
            if ($Sql -match 'FROM monitoring_incidents') { throw 'db read error' }
            if ($Sql -match 'INSERT INTO remediation_logs') { [string[]]$o = @('962'); return ,$o }
            [string[]]$e = @(); return ,$e
        }
        $rIncErr = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-DNS-RECONCILE' -PolicyRegistry $reg -Config $cfg `
            -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true -StaleDnsEvents $goodEv
        $rIncErr.Status | Should Be 'failed'
        $rIncErr.ReasonCode | Should Be 'db_error'
        $rIncErr.Success | Should Be $false
    }

    It 'Emits read-only DIAG-WU-CACHE-HEALTH and DIAG-TIME-SYNC-SKEW diagnostics without mutating services or time' {
        $cfg = New-TestMonitorConfig
        $cfg.Thresholds.CpuWarnPercent  = 100
        $cfg.Thresholds.RamWarnPercent  = 100
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100

        $script:openedDiag = @()
        $script:resolvedDiag = @()
        Mock Open-OrUpdateIncident {
            param($DeviceId, $ComputerName, $Department, $IncidentType, $Severity, $Summary, $Details)
            $script:openedDiag += [pscustomobject]@{ Type = $IncidentType; Severity = $Severity; Summary = $Summary; Details = $Details }
            return 777
        }
        Mock Resolve-Incident {
            param($DeviceId, $ComputerName, $Department, $IncidentType)
            $script:resolvedDiag += $IncidentType
            return 0
        }
        Mock Save-DeviceMetrics { return 1 }

        $refUtc = [datetime]::UtcNow
        $mHealth = & $HealthCheckScriptBlock @() 3 $false 15 25 $true $refUtc $null
        ($mHealth.PSObject.Properties.Name -contains 'WuPendingReboot') | Should Be $true
        ($mHealth.PSObject.Properties.Name -contains 'WuActiveInstall') | Should Be $true
        ($mHealth.PSObject.Properties.Name -contains 'ClockSkewSeconds') | Should Be $true

        # Skew > 120s and pending reboot -> opens diagnostics read-only
        $mBad = [pscustomobject]@{
            ComputerName = 'WS-DIAG01'; OsName = 'Microsoft Windows 11 Pro'; ProductType = 'WinNT'; InstallationType = 'Client'
            CpuPct = 10; RamUsedPct = 40; CDiskUsedPct = 50; SpoolerStatus = 'Running'; PrintJobCount = 0; StuckPrintJobs = 0
            StoppedServices = @(); PredictiveSignals = @()
            WuPendingReboot = $true; WuActiveInstall = $false; WuServiceStatus = 'Running'; TrustedInstallerStatus = 'Stopped'
            EmitWuDiagnosticIncident = $true
            ClockSkewSeconds = 185.4; ClientUtcIso = $refUtc.AddSeconds(185.4).ToString('o')
        }
        Evaluate-HealthMetrics -DeviceId 41 -Metrics $mBad -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $true `
            -Credential $null -LogFile $null -ReferenceTimeUtc $refUtc
        @($script:openedDiag | Where-Object { $_.Type -eq 'wu_cache_health' -and $_.Severity -eq 'info' }).Count | Should Be 1
        @($script:openedDiag | Where-Object { $_.Type -eq 'time_sync_skew' -and $_.Severity -eq 'warning' }).Count | Should Be 1

        # Healthy WU & <=120s skew -> resolves both cleanly
        $mGood = [pscustomobject]@{
            ComputerName = 'WS-DIAG01'; OsName = 'Microsoft Windows 11 Pro'; ProductType = 'WinNT'; InstallationType = 'Client'
            CpuPct = 10; RamUsedPct = 40; CDiskUsedPct = 50; SpoolerStatus = 'Running'; PrintJobCount = 0; StuckPrintJobs = 0
            StoppedServices = @(); PredictiveSignals = @()
            WuPendingReboot = $false; WuActiveInstall = $false; WuServiceStatus = 'Stopped'; TrustedInstallerStatus = 'Stopped'
            EmitWuDiagnosticIncident = $true
            ClockSkewSeconds = 4.2; ClientUtcIso = $refUtc.AddSeconds(4.2).ToString('o')
        }
        Evaluate-HealthMetrics -DeviceId 41 -Metrics $mGood -DeviceType 'workstation' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $true `
            -Credential $null -LogFile $null -ReferenceTimeUtc $refUtc
        ($script:resolvedDiag -contains 'wu_cache_health') | Should Be $true
        ($script:resolvedDiag -contains 'time_sync_skew') | Should Be $true
    }
}

Describe 'Proactive Monitor - Phase 12 Critical Email Notification & Deduplication' {
    function New-Phase12TestConfig {
        $cfg = New-TestMonitorConfig
        $cfg.N8n = [pscustomobject]@{
            Enabled                     = $true
            Mode                        = 'test'
            WebhookUrl                  = 'http://127.0.0.1:5678/webhook/monitor-critical-alert'
            CriticalWebhookUrl          = 'http://127.0.0.1:5678/webhook/monitor-critical-alert'
            RecoveryWebhookUrl          = 'http://127.0.0.1:5678/webhook/monitor-recovery-alert'
            WebhookSecretEnvVar         = 'PROACTIVE_MON_TEST_WEBHOOK_SECRET'
            PortalUrl                   = 'http://10.0.0.10:8080/'
            CompanionAppHealthUrl             = 'http://127.0.0.1:8000/api/health'
            TimeoutSeconds              = 5
            DeduplicationEnabled        = $true
            MaxRetries                  = 5
            ConfirmOfflineCycles        = 2
            ConfirmDbFailureCycles      = 2
            ConfirmServiceStoppedCycles = 2
            Categories                  = [pscustomobject]@{
                ServerUnavailable       = $true
                DcUnavailable           = $true
                MonitoringDbUnavailable = $true
                CompanionAppDbUnavailable     = $true
                MonitoringEngineDown    = $true
                SecurityIncident        = $true
                RemediationFailed       = $true
                ServerPerformance       = $true
                ServerServiceStopped    = $true
                ServerDiskSustained     = $true
            }
        }
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'ServerCpuCritPercent' -Value 90 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'ServerRamCritPercent' -Value 90 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'ServerPerfSustainedMinutes' -Value 30 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'ServerPerfRecoveryPercent' -Value 85 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'ServerPerfRecoveryMinutes' -Value 10 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'ServerDiskSustainedCritPercent' -Value 95 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'SustainedMaxGapMinutes' -Value 12 -Force
        $cfg.Thresholds | Add-Member -MemberType NoteProperty -Name 'MinConsecutiveSamples' -Value 2 -Force
        return $cfg
    }

    It 'Sends one email on confirmed MON-SERVER offline, deduplicates repeats, and sends one recovery email' {
        $cfg = New-Phase12TestConfig
        $memNotify = @{}
        $script:sentPayloads = @()
        Mock Send-N8nEvent { param($N8nConfig, $Payload, $IsDryRun, $LogFile) $script:sentPayloads += $Payload; return $true }

        # Single transient failure (occurrence 1 < ConfirmOfflineCycles=2) must NOT alert
        $elig1 = (1 -ge (Get-N8nNotificationSettings -Config $cfg).ConfirmOfflineCycles)
        $elig1 | Should Be $false

        # Confirmed offline (cycle 2) -> enqueues 1 critical alert
        $r1 = Enqueue-CriticalNotification -DeviceId 1 -IncidentId 101 -ComputerName 'MON-SERVER' -IpAddress '10.0.0.10' `
            -DeviceType 'server' -IncidentType 'device_offline' -Category 'server_unavailable' -Severity 'critical' `
            -IncidentTitle 'Critical Server Unavailable' -Description 'MON-SERVER unreachable for 2 consecutive checks.' `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $r1.Enqueued | Should Be $true
        $script:sentPayloads.Count | Should Be 1
        $script:sentPayloads[0].event_kind | Should Be 'critical_alert'
        $script:sentPayloads[0].computer_name | Should Be 'MON-SERVER'

        # Simulate successful delivery by n8n
        $fp = 'device:1:incident:device_offline'
        $memNotify.States[$fp].IsAlertDelivered = $true
        $memNotify.States[$fp].LifecycleState = 'alert_sent'

        # Repeated identical event sends NO duplicate email
        $r2 = Enqueue-CriticalNotification -DeviceId 1 -IncidentId 101 -ComputerName 'MON-SERVER' -IpAddress '10.0.0.10' `
            -DeviceType 'server' -IncidentType 'device_offline' -Category 'server_unavailable' -Severity 'critical' `
            -IncidentTitle 'Critical Server Unavailable' -Description 'Still offline.' `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $r2.Enqueued | Should Be $false
        $r2.Deduplicated | Should Be $true
        $script:sentPayloads.Count | Should Be 1

        # Recovery sends ONE recovery email; repeated recovery sends NO duplicate
        $rec1 = Enqueue-RecoveryNotification -DeviceId 1 -IncidentId 101 -ComputerName 'MON-SERVER' -IpAddress '10.0.0.10' `
            -DeviceType 'server' -IncidentType 'device_offline' -Category 'server_unavailable' -IncidentTitle 'Critical Server Restored' `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $rec1.Enqueued | Should Be $true
        $script:sentPayloads.Count | Should Be 2
        $script:sentPayloads[1].event_kind | Should Be 'recovery_alert'

        $rec2 = Enqueue-RecoveryNotification -DeviceId 1 -IncidentId 101 -ComputerName 'MON-SERVER' -IpAddress '10.0.0.10' `
            -DeviceType 'server' -IncidentType 'device_offline' -Category 'server_unavailable' -IncidentTitle 'Critical Server Restored' `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $rec2.Enqueued | Should Be $false
        $script:sentPayloads.Count | Should Be 2
    }

    It 'Enforces 30-min sustained CPU, prevents repeats for hours, handles gaps/offline safely, and recovers below 85% for 10 min' {
        $cfg = New-Phase12TestConfig
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100
        $memSustained = @{}
        $memNotify = @{}
        $script:sentPayloads = @()
        Mock Open-OrUpdateIncident { return 201 }
        Mock Resolve-Incident { return 1 }
        Mock Save-DeviceMetrics { return 1 }
        Mock Send-N8nEvent { param($N8nConfig, $Payload, $IsDryRun, $LogFile) $script:sentPayloads += $Payload; return $true }

        $t0 = [datetime]::new(2026, 12, 10, 8, 0, 0, [System.DateTimeKind]::Utc)
        $mkMetrics = {
            param([string]$Name, $Cpu, $Ram)
            [pscustomobject]@{
                ComputerName = $Name; OsName = 'Windows Server 2019'; ProductType = 'ServerNT'; InstallationType = 'Server'
                CpuPct = $Cpu; RamUsedPct = $Ram; CDiskUsedPct = 40; SpoolerStatus = 'Running'; PrintJobCount = 0; StuckPrintJobs = 0
                StoppedServices = @(); PredictiveSignals = @()
            }
        }

        # Cycles 0..25m above 90% -> NO email yet
        foreach ($m in @(0, 5, 10, 15, 20, 25)) {
            Evaluate-HealthMetrics -DeviceId 1 -Metrics (& $mkMetrics 'MON-SERVER' 94 50) -DeviceType 'server' -Department 'IT' `
                -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
                -ReferenceTimeUtc $t0.AddMinutes($m) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
        }
        $script:sentPayloads.Count | Should Be 0

        # Missing cycle test on a second server (DC, device 2): 94% at 0m, missing 5m & 10m (gap 15m > 12m), 94% at 15m & 30m -> must NOT alert at 30m because streak reset at 15m!
        Evaluate-HealthMetrics -DeviceId 2 -Metrics (& $mkMetrics 'DC' 94 40) -DeviceType 'dc' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
            -ReferenceTimeUtc $t0 -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.5'
        Evaluate-HealthMetrics -DeviceId 2 -Metrics (& $mkMetrics 'DC' 94 40) -DeviceType 'dc' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
            -ReferenceTimeUtc $t0.AddMinutes(15) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.5'
        Evaluate-HealthMetrics -DeviceId 2 -Metrics (& $mkMetrics 'DC' 94 40) -DeviceType 'dc' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
            -ReferenceTimeUtc $t0.AddMinutes(30) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.5'
        @($script:sentPayloads | Where-Object { $_.computer_name -eq 'DC' }).Count | Should Be 0

        # MON-SERVER reaches 30 consecutive minutes -> sends ONE critical email
        Evaluate-HealthMetrics -DeviceId 1 -Metrics (& $mkMetrics 'MON-SERVER' 95 50) -DeviceType 'server' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
            -ReferenceTimeUtc $t0.AddMinutes(30) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
        @($script:sentPayloads | Where-Object { $_.computer_name -eq 'MON-SERVER' -and $_.category -eq 'server_cpu_sustained' }).Count | Should Be 1
        $memNotify.States['device:1:incident:cpu_high'].IsAlertDelivered = $true
        $memNotify.States['device:1:incident:cpu_high'].LifecycleState = 'alert_sent'

        # Remains above 90% for 4 hours -> ZERO repeated emails
        foreach ($m in @(60, 120, 180, 240)) {
            Evaluate-HealthMetrics -DeviceId 1 -Metrics (& $mkMetrics 'MON-SERVER' 96 50) -DeviceType 'server' -Department 'IT' `
                -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
                -ReferenceTimeUtc $t0.AddMinutes($m) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
        }
        $script:sentPayloads.Count | Should Be 1

        # Missing/null CPU metric (server briefly offline) must NOT trigger recovery
        $nullCheck = Update-SustainedServerMetricWindow -DeviceId 1 -ComputerName 'MON-SERVER' -DeviceType 'server' `
            -MetricName 'cpu_pct' -MetricValue $null -ObservedAtUtc $t0.AddMinutes(245) `
            -HighThreshold 90 -SustainedMinutes 30 -RecoveryThreshold 85 -RecoveryMinutes 10 -MemoryStore $memSustained
        $nullCheck.State | Should Be 'active'
        $nullCheck.ShouldRecover | Should Be $false

        # Hysteresis band (87%) does NOT recover
        Evaluate-HealthMetrics -DeviceId 1 -Metrics (& $mkMetrics 'MON-SERVER' 87 50) -DeviceType 'server' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
            -ReferenceTimeUtc $t0.AddMinutes(250) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
        $script:sentPayloads.Count | Should Be 1

        # Below 85% for 0, 5 min -> not yet recovered; at 10 min -> sends ONE recovery email
        foreach ($m in @(255, 260)) {
            Evaluate-HealthMetrics -DeviceId 1 -Metrics (& $mkMetrics 'MON-SERVER' 72 50) -DeviceType 'server' -Department 'IT' `
                -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
                -ReferenceTimeUtc $t0.AddMinutes($m) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
        }
        $script:sentPayloads.Count | Should Be 1

        Evaluate-HealthMetrics -DeviceId 1 -Metrics (& $mkMetrics 'MON-SERVER' 70 50) -DeviceType 'server' -Department 'IT' `
            -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null `
            -ReferenceTimeUtc $t0.AddMinutes(265) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
        $script:sentPayloads.Count | Should Be 2
        $script:sentPayloads[1].event_kind | Should Be 'recovery_alert'
        $script:sentPayloads[1].category | Should Be 'server_cpu_sustained'
    }

    It 'Tracks RAM independently from CPU and different servers independently' {
        $cfg = New-Phase12TestConfig
        $cfg.Thresholds.DiskWarnPercent = 100
        $cfg.Thresholds.DiskCritPercent = 100
        $memSustained = @{}
        $memNotify = @{}
        $script:sentPayloads = @()
        Mock Open-OrUpdateIncident { return 301 }
        Mock Resolve-Incident { return 1 }
        Mock Save-DeviceMetrics { return 1 }
        Mock Send-N8nEvent { param($N8nConfig, $Payload, $IsDryRun, $LogFile) $script:sentPayloads += $Payload; return $true }

        $t0 = [datetime]::new(2026, 12, 10, 9, 0, 0, [System.DateTimeKind]::Utc)
        # MON-SERVER has high RAM (93%) while CPU is normal (15%); DC has high CPU (94%) while RAM is normal (45%)
        foreach ($m in @(0, 5, 10, 15, 20, 25, 30)) {
            $mT = [pscustomobject]@{ ComputerName = 'MON-SERVER'; CpuPct = 15; RamUsedPct = 93; CDiskUsedPct = 40; SpoolerStatus = 'Running'; StuckPrintJobs = 0; StoppedServices = @(); PredictiveSignals = @() }
            $mD = [pscustomobject]@{ ComputerName = 'DC'; CpuPct = 94; RamUsedPct = 45; CDiskUsedPct = 40; SpoolerStatus = 'Running'; StuckPrintJobs = 0; StoppedServices = @(); PredictiveSignals = @() }
            Evaluate-HealthMetrics -DeviceId 1 -Metrics $mT -DeviceType 'server' -Department 'IT' -WatchServices @() -PingOk $true -Config $cfg -IsLocal $true -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null -ReferenceTimeUtc $t0.AddMinutes($m) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.10'
            Evaluate-HealthMetrics -DeviceId 2 -Metrics $mD -DeviceType 'dc' -Department 'IT' -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null -ReferenceTimeUtc $t0.AddMinutes($m) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify -IpAddress '10.0.0.5'
        }
        $script:sentPayloads.Count | Should Be 2
        @($script:sentPayloads | Where-Object { $_.computer_name -eq 'MON-SERVER' -and $_.category -eq 'server_ram_sustained' }).Count | Should Be 1
        @($script:sentPayloads | Where-Object { $_.computer_name -eq 'DC' -and $_.category -eq 'server_cpu_sustained' }).Count | Should Be 1
    }

    It 'Excludes all workstation offline, disk, CPU, RAM, BSOD, and multi-workstation events and rejects malformed payloads' {
        $cfg = New-Phase12TestConfig
        $memSustained = @{}
        $memNotify = @{}
        $script:sentPayloads = @()
        Mock Open-OrUpdateIncident { return 401 }
        Mock Resolve-Incident { return 0 }
        Mock Save-DeviceMetrics { return 1 }
        Mock Send-N8nEvent { param($N8nConfig, $Payload, $IsDryRun, $LogFile) $script:sentPayloads += $Payload; return $true }

        $t0 = [datetime]::new(2026, 12, 10, 10, 0, 0, [System.DateTimeKind]::Utc)
        # Workstation offline / disk / CPU / RAM / BSOD -> ZERO emails
        foreach ($wsId in @(10, 11, 12)) {
            $rOff = Enqueue-CriticalNotification -DeviceId $wsId -IncidentId 401 -ComputerName "WS-$wsId" -DeviceType 'workstation' `
                -IncidentType 'device_offline' -Category 'server_unavailable' -Severity 'critical' -IncidentTitle 'WS Offline' -Description 'Test' `
                -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
            $rOff.Enqueued | Should Be $false
            $rOff.Reason | Should Be 'excluded_workstation_device'
        }
        foreach ($m in @(0, 5, 10, 15, 20, 25, 30)) {
            $mWs = [pscustomobject]@{ ComputerName = 'WORKSTATION-02'; CpuPct = 98; RamUsedPct = 96; CDiskUsedPct = 97; SpoolerStatus = 'Running'; StuckPrintJobs = 0; StoppedServices = @(); PredictiveSignals = @() }
            Evaluate-HealthMetrics -DeviceId 30 -Metrics $mWs -DeviceType 'workstation' -Department 'Engineering' -WatchServices @() -PingOk $true -Config $cfg -IsLocal $false -IsDbActive $false -IsDryRun $false -Credential $null -LogFile $null -ReferenceTimeUtc $t0.AddMinutes($m) -SupportsNotifyOutbox $true -MemorySustainedStore $memSustained -MemoryNotifyStore $memNotify
        }
        # Malformed / missing ComputerName or ineligible category rejected
        $rBad1 = Enqueue-CriticalNotification -ComputerName '' -DeviceType 'server' -IncidentType 'x' -Category 'server_unavailable' -Severity 'critical' -IncidentTitle 'Bad' -Description 'Bad' -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $rBad2 = Enqueue-CriticalNotification -ComputerName 'MON-SERVER' -DeviceType 'server' -IncidentType 'x' -Category 'unknown_cat' -Severity 'critical' -IncidentTitle 'Bad' -Description 'Bad' -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $rBad3 = Enqueue-CriticalNotification -ComputerName 'MON-SERVER' -DeviceType 'server' -IncidentType 'x' -Category 'server_unavailable' -Severity 'warning' -IncidentTitle 'Warn' -Description 'Warn' -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $rBad1.Enqueued | Should Be $false
        $rBad2.Enqueued | Should Be $false
        $rBad3.Enqueued | Should Be $false
        $script:sentPayloads.Count | Should Be 0
    }

    It 'Sends zero emails for successful remediation and one email for failed approved remediation, plus Companion App & DB fallback persistence' {
        $cfg = New-Phase12TestConfig
        $memNotify = @{}
        $script:sentPayloads = @()
        Mock Open-OrUpdateIncident { return 501 }
        Mock Resolve-Incident { return 1 }
        Mock Send-N8nEvent { param($N8nConfig, $Payload, $IsDryRun, $LogFile) $script:sentPayloads += $Payload; return $true }

        # Successful remediation -> ZERO email
        Invoke-RemediationFailureNotification -DeviceId 30 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' -PolicyId 'REM-CLIENT-WER-TEMP-CLEANUP' `
            -RemediationStatus 'succeeded' -FailureReason '' -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $true `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $script:sentPayloads.Count | Should Be 0

        # Critical remediation failure -> ONE email; duplicate failure -> NO duplicate email
        Invoke-RemediationFailureNotification -DeviceId 30 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' -PolicyId 'REM-CLIENT-WER-TEMP-CLEANUP' `
            -RemediationStatus 'verification_failed' -FailureReason 'File lock persisted' -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $true `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        Invoke-RemediationFailureNotification -DeviceId 30 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' -PolicyId 'REM-CLIENT-WER-TEMP-CLEANUP' `
            -RemediationStatus 'failed' -FailureReason 'Retry failed' -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $true `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        $script:sentPayloads.Count | Should Be 1
        $script:sentPayloads[0].category | Should Be 'remediation_failed'

        # Read-only Companion App DB check detects healthy vs degraded
        $itOk = Test-CompanionAppDatabaseHealth -ProbeOverride { param($u) [pscustomobject]@{ status = 'healthy'; database = [pscustomobject]@{ status = 'connected' } } }
        $itOk.Healthy | Should Be $true
        $itBad = Test-CompanionAppDatabaseHealth -ProbeOverride { param($u) [pscustomobject]@{ status = 'degraded'; database = [pscustomobject]@{ status = 'disconnected' } } }
        $itBad.Healthy | Should Be $false

        # Local DB outage fallback state survives restarts without sending duplicate alerts
        $tmpState = Join-Path $env:TEMP ("proactive_db_fallback_{0}.json" -f ([guid]::NewGuid().ToString('N')))
        try {
            $s1 = Update-LocalDbHealthFallbackState -DbHealthy $false -ErrorMessage 'timeout' -StatePath $tmpState -Config $cfg -IsDryRun $false -LogFile $null
            $s1.AlertSent | Should Be $false # single transient check does not alert
            $s2 = Update-LocalDbHealthFallbackState -DbHealthy $false -ErrorMessage 'timeout' -StatePath $tmpState -Config $cfg -IsDryRun $false -LogFile $null
            $s2.AlertSent | Should Be $true
            $s3 = Update-LocalDbHealthFallbackState -DbHealthy $false -ErrorMessage 'timeout' -StatePath $tmpState -Config $cfg -IsDryRun $false -LogFile $null
            @($script:sentPayloads | Where-Object { $_.category -eq 'monitoring_db_unavailable' -and $_.event_kind -eq 'critical_alert' }).Count | Should Be 1
            $s4 = Update-LocalDbHealthFallbackState -DbHealthy $true -StatePath $tmpState -Config $cfg -IsDryRun $false -LogFile $null
            $s4.AlertSent | Should Be $false
            @($script:sentPayloads | Where-Object { $_.category -eq 'monitoring_db_unavailable' -and $_.event_kind -eq 'recovery_alert' }).Count | Should Be 1
        } finally {
            Remove-Item -Path $tmpState -Force -ErrorAction SilentlyContinue
        }
    }

}

Describe 'Proactive Monitor - Phase 12 Webhook Security & Workflow Validation' {
    It 'Enforces webhook authentication, prevents secret leakage, and validates n8n workflow safety' {
        $cfg = [pscustomobject]@{
            N8n = [pscustomobject]@{
                Enabled             = $true
                Mode                = 'test'
                WebhookUrl          = 'http://127.0.0.1:5678/webhook/monitor-critical-alert'
                CriticalWebhookUrl  = 'http://127.0.0.1:5678/webhook/monitor-critical-alert'
                RecoveryWebhookUrl  = 'http://127.0.0.1:5678/webhook/monitor-recovery-alert'
                WebhookSecretEnvVar = 'PROACTIVE_MON_TEST_WEBHOOK_SECRET'
                WebhookSecretFile   = 'C:\ProactiveMonitor\secrets\nonexistent_test_secret.xml'
                TimeoutSeconds      = 5
            }
        }
        $prevEnv = $env:PROACTIVE_MON_TEST_WEBHOOK_SECRET
        $env:PROACTIVE_MON_TEST_WEBHOOK_SECRET = $null
        try {
            $res = Send-N8nEvent -N8nConfig $cfg.N8n -Payload @{ event_kind = 'critical_alert'; category = 'server_unavailable'; computer_name = 'MON-SERVER' } -IsDryRun $false -LogFile $null
            $res | Should Be $false
        } finally {
            $env:PROACTIVE_MON_TEST_WEBHOOK_SECRET = $prevEnv
        }

        # Validate all n8n workflow JSONs: Email only, no Telegram/WhatsApp, no executeCommand/PowerShell, no hardcoded secrets
        $repoRoot = Split-Path $PSScriptRoot -Parent
        $wfFiles = @(Get-ChildItem -Path (Join-Path $repoRoot 'n8n') -Filter '*.json' -File)
        $wfFiles.Count | Should Be 3
        foreach ($wf in $wfFiles) {
            $raw = Get-Content -Path $wf.FullName -Raw
            $obj = $raw | ConvertFrom-Json
            ($raw -match 'telegram|whatsapp|pushover|ntfy|executeCommand|powershell') | Should Be $false
            ($raw -match 'password\s*[:=]\s*["''][^"'']+["'']') | Should Be $false
            $obj.active | Should Be $false
        }
    }
}

Describe 'Proactive Monitor - Phase 13 Sign-off & Complete Safety Pipeline' {
    It 'Generates per-device remediation failure fingerprints so distinct hosts do not collide' {
        $cfg = New-TestMonitorConfig
        $cfg.N8n = [pscustomobject]@{
            Enabled = $true; Mode = 'production'
            WebhookUrl = 'http://127.0.0.1:5678/webhook/monitor-critical-alert'
            CriticalWebhookUrl = 'http://127.0.0.1:5678/webhook/monitor-critical-alert'
            RecoveryWebhookUrl = 'http://127.0.0.1:5678/webhook/monitor-recovery-alert'
            TimeoutSeconds = 5; DeduplicationEnabled = $true; MaxRetries = 5
            Categories = [pscustomobject]@{ RemediationFailed = $true }
        }
        $memNotify = @{}
        $script:sentFp = @()
        Mock Open-OrUpdateIncident { return 701 }
        Mock Resolve-Incident { return 1 }
        Mock Send-N8nEvent { param($N8nConfig, $Payload) $script:sentFp += $Payload.incident_fingerprint; return $true }

        Invoke-RemediationFailureNotification -DeviceId 30 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' -PolicyId 'REM-CLIENT-WER-TEMP-CLEANUP' `
            -RemediationStatus 'failed' -FailureReason 'err1' -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $true `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify
        Invoke-RemediationFailureNotification -DeviceId 19 -ComputerName 'AKHALED' -DeviceType 'workstation' -PolicyId 'REM-CLIENT-WER-TEMP-CLEANUP' `
            -RemediationStatus 'failed' -FailureReason 'err2' -SafetyClassification 'APPROVED_AUTONOMOUS' -SupportsNotifyOutbox $true `
            -Config $cfg -IsDbActive $false -IsDryRun $false -LogFile $null -MemoryNotifyStore $memNotify

        $script:sentFp.Count | Should Be 2
        $script:sentFp[0] | Should Be 'remediation:WORKSTATION-02:REM-CLIENT-WER-TEMP-CLEANUP'
        $script:sentFp[1] | Should Be 'remediation:AKHALED:REM-CLIENT-WER-TEMP-CLEANUP'
    }

    It 'Enforces DB kill-switch, cooldowns, verification, and audit failure visibility across all REM-MON-* self-heal policies' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true
        $tmpDir = Join-Path $env:TEMP ("proactive_ph13_sh_{0}" -f [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        try {
            $cfg | Add-Member -MemberType NoteProperty -Name 'Execution' -Value ([pscustomobject]@{ LogDirectory = $tmpDir; LogRetentionDays = 14 }) -Force
            $reg = Get-RemediationPolicyRegistry -Config $cfg -IsDbActive $false -SupportsPolicyDb $false

            # 1. DB master switch OFF blocks monitoring self-heal fail-closed
            Mock Get-DbRemediationMasterSwitch { return $false }
            $rDbOff = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-LOCK-RECOVERY' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true
            $rDbOff.Status | Should Be 'blocked'
            $rDbOff.ReasonCode | Should Be 'db_disabled'

            # 2. REM-MON-STALE-LOCK-RECOVERY succeeds & verifies when 1 stale lock exists; then skips on 5m cooldown
            Mock Get-DbRemediationMasterSwitch { return $true }
            $script:staleLockPhase = 1
            Mock Invoke-MonitorSql {
                param($DbConfig, $Sql, $IsDbActive)
                $s = "$Sql"
                if ($s -match "status = 'running'") {
                    if ($script:staleLockPhase -eq 1) {
                        $script:staleLockPhase = 2
                        [string[]]$o = @('1'); return ,$o
                    }
                    [string[]]$o = @('0'); return ,$o
                }
                if ($s -match "remediation_id = 'REM-MON-STALE-LOCK-RECOVERY'") {
                    [string[]]$o = @('0'); return ,$o
                }
                [string[]]$e = @(); return ,$e
            }
            Mock Resolve-StaleRemediationLocks { return 1 }
            Mock Save-RemediationLog { return 991L }
            $rLockOk = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-LOCK-RECOVERY' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true
            $rLockOk.Status | Should Be 'succeeded'
            $rLockOk.Success | Should Be $true

            # Now simulate cooldown active for REM-MON-STALE-LOCK-RECOVERY
            Mock Invoke-MonitorSql {
                param($DbConfig, $Sql, $IsDbActive)
                $s = "$Sql"
                if ($s -match "status = 'running'") { [string[]]$o = @('1'); return ,$o }
                if ($s -match "remediation_id = 'REM-MON-STALE-LOCK-RECOVERY'") { [string[]]$o = @('1'); return ,$o }
                [string[]]$e = @(); return ,$e
            }
            $rLockCd = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-STALE-LOCK-RECOVERY' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true
            $rLockCd.Status | Should Be 'skipped'
            $rLockCd.ReasonCode | Should Be 'cooldown_active'
            $rLockCd.Success | Should Be $false

            # 3. REM-MON-LOG-RETENTION-CLEANUP respects 60m cooldown when expired logs exist
            $expLog = Join-Path $tmpDir 'monitor_20250102.log'
            'expired' | Set-Content -Path $expLog -Encoding UTF8 -Force
            (Get-Item $expLog).LastWriteTime = (Get-Date).AddDays(-30)
            Mock Invoke-MonitorSql {
                param($DbConfig, $Sql, $IsDbActive)
                if ("$Sql" -match "remediation_id = 'REM-MON-LOG-RETENTION-CLEANUP'") { [string[]]$o = @('1'); return ,$o }
                [string[]]$e = @(); return ,$e
            }
            $rLogCd = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-LOG-RETENTION-CLEANUP' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true
            $rLogCd.Status | Should Be 'skipped'
            $rLogCd.ReasonCode | Should Be 'cooldown_active'
            (Test-Path $expLog) | Should Be $true

            # 4. Audit persistence failure in self-heal surfaces visibly (Success=$false, AuditRecorded=$false)
            Mock Invoke-MonitorSql {
                param($DbConfig, $Sql, $IsDbActive)
                [string[]]$o = @('0'); return ,$o
            }
            Mock Save-RemediationLog { throw 'audit disk full' }
            $rAudFail = Invoke-MonitoringSelfHealPolicy -PolicyId 'REM-MON-LOG-RETENTION-CLEANUP' -PolicyRegistry $reg -Config $cfg `
                -IsDbActive $true -IsDryRun $false -SupportsRichAudit $true -SupportsPolicyColumns $true
            $rAudFail.Status | Should Be 'failed'
            $rAudFail.ReasonCode | Should Be 'audit_persistence_failed'
            $rAudFail.Success | Should Be $false
            $rAudFail.AuditRecorded | Should Be $false
        } finally {
            Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Rejects DB tampering on PROHIBITED/DIAGNOSTIC policies and rejects unreadable post-verification probes' {
        $cfg = New-TestMonitorConfig
        $cfg.AutoRemediation.Enabled = $true

        # Simulate compromised DB rows attempting to enable PROHIBITED and elevate DIAGNOSTIC_ONLY
        Mock Invoke-MonitorSql {
            param($DbConfig, $Sql, $IsDbActive)
            if ("$Sql" -match 'FROM remediation_policies') {
                [string[]]$rows = @(
                    'PROHIB-SERVER-REMEDIATION|APPROVED_AUTONOMOUS|t|attacker|2026-12-10T00:00:00Z',
                    'DIAG-DISK-PRESSURE|APPROVED_AUTONOMOUS|t|attacker|2026-12-10T00:00:00Z'
                )
                return ,$rows
            }
            [string[]]$e = @(); return ,$e
        }
        $reg = Get-RemediationPolicyRegistry -Config $cfg -IsDbActive $true -SupportsPolicyDb $true
        $reg.Valid | Should Be $true
        $reg.Policies['PROHIB-SERVER-REMEDIATION'].SafetyClassification | Should Be 'PROHIBITED'
        $reg.Policies['PROHIB-SERVER-REMEDIATION'].Enabled | Should Be $false
        $reg.Policies['PROHIB-SERVER-REMEDIATION'].TamperBlocked | Should Be $true
        $reg.Policies['DIAG-DISK-PRESSURE'].SafetyClassification | Should Be 'DIAGNOSTIC_ONLY'
        $reg.Policies['DIAG-DISK-PRESSURE'].TamperBlocked | Should Be $true

        # Post-probe with InsufficientPermission=$true must fail verification (never falsely report succeeded)
        Mock Get-DbRemediationMasterSwitch { return $true }
        Mock Test-RemediationCooldown { return [pscustomobject]@{ Blocked = $false; Reason = $null } }
        Mock Test-DeviceHasOpenCrashIncident { return $false }
        Mock Save-RemediationLog { param($UpdateLogId) if ($UpdateLogId -gt 0) { return $UpdateLogId }; return 995L }

        $script:pSeq = 0
        $probePermLost = {
            param($c, $dir, $l, $cr, $cfg, $to)
            $script:pSeq++
            if ($script:pSeq -eq 1) {
                return [pscustomobject]@{
                    Exists=$true; IsReparsePoint=$false; InsufficientPermission=$false; ActiveUpdate=$false; WerSvcRunning=$false
                    CandidateCount=1; CandidateFiles=@('old.tmp'); PresentFiles=@('old.tmp')
                    ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'
                }
            }
            return [pscustomobject]@{
                Exists=$true; IsReparsePoint=$false; InsufficientPermission=$true; ActiveUpdate=$false; WerSvcRunning=$false
                CandidateCount=0; CandidateFiles=@(); PresentFiles=@()
                ProductType='WinNT'; InstallationType='Client'; OsName='Microsoft Windows 11 Pro'
            }
        }
        $cleanStub = {
            param($c, $dir, $l, $cr, $cfg, $to)
            [pscustomobject]@{ AbortedReason=$null; DeletedCount=1; DeletedFiles=@('old.tmp'); FailedCount=0; FailedFiles=@(); BytesFreed=100L; LockedSkipped=0; IneligibleSkipped=0; InsufficientPermission=$false }
        }
        $rPostPerm = Invoke-ApprovedRemediation -DeviceId 35 -IncidentId 298 -ComputerName 'WORKSTATION-02' -DeviceType 'workstation' `
            -IncidentType 'disk_high_wer_temp' -ServiceName 'C:\ProgramData\Microsoft\Windows\WER\Temp' -Config $cfg -IsLocal $false -IsDbActive $true -IsDryRun $false `
            -Credential $null -LogFile $null -SupportsRichAudit $true -SupportsPolicyColumns $true `
            -PolicyRegistry $reg -TargetServiceProbe $probePermLost -TargetServiceStart $cleanStub
        $rPostPerm.Status | Should Be 'verification_failed'
        $rPostPerm.Success | Should Be $false
    }
}
