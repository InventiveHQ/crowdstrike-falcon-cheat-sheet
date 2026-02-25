<#
.SYNOPSIS
    Performs a comprehensive health check on the CrowdStrike Falcon sensor.

.DESCRIPTION
    Checks the CrowdStrike Falcon sensor status including service state, sensor version,
    Reduced Functionality Mode (RFM), CID/AID retrieval, last connection time,
    cloud connectivity, and sensor configuration from the registry.

.EXAMPLE
    .\Get-FalconSensorHealth.ps1

    Runs a full Falcon sensor health check and displays the results.

.EXAMPLE
    .\Get-FalconSensorHealth.ps1 | Out-File -FilePath "C:\Temp\falcon-health.txt"

    Runs the health check and saves output to a file.

.NOTES
    Author:  Inventive HQ (https://inventivehq.com)
    License: MIT
    Requires: Administrator privileges for full registry access
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"

function Write-Section {
    param([string]$Title)
    Write-Output ""
    Write-Output ("=" * 60)
    Write-Output "  $Title"
    Write-Output ("=" * 60)
}

function Write-CheckResult {
    param(
        [string]$Label,
        [string]$Value,
        [string]$Status = "INFO"
    )
    $prefix = switch ($Status) {
        "OK"      { "[OK]   " }
        "WARN"    { "[WARN] " }
        "FAIL"    { "[FAIL] " }
        default   { "[INFO] " }
    }
    Write-Output "$prefix $Label : $Value"
}

# ---------------------------------------------------------------
# Header
# ---------------------------------------------------------------
Write-Output ""
Write-Output "CrowdStrike Falcon Sensor Health Check"
Write-Output "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Output "Hostname:  $env:COMPUTERNAME"

# ---------------------------------------------------------------
# 1. Service Status
# ---------------------------------------------------------------
Write-Section "Service Status"

$csService = Get-Service -Name "CSFalconService" -ErrorAction SilentlyContinue
if ($csService) {
    $status = if ($csService.Status -eq "Running") { "OK" } else { "FAIL" }
    Write-CheckResult -Label "CSFalconService" -Value $csService.Status -Status $status
    Write-CheckResult -Label "Start Type" -Value $csService.StartType
} else {
    Write-CheckResult -Label "CSFalconService" -Value "NOT FOUND" -Status "FAIL"
}

$csAgentService = Get-Service -Name "csagent" -ErrorAction SilentlyContinue
if ($csAgentService) {
    $status = if ($csAgentService.Status -eq "Running") { "OK" } else { "FAIL" }
    Write-CheckResult -Label "csagent (driver)" -Value $csAgentService.Status -Status $status
} else {
    Write-CheckResult -Label "csagent (driver)" -Value "NOT FOUND" -Status "WARN"
}

# ---------------------------------------------------------------
# 2. Sensor Version
# ---------------------------------------------------------------
Write-Section "Sensor Version"

$sensorRegPath = "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default"
$sensorVersion = (Get-ItemProperty -Path $sensorRegPath -ErrorAction SilentlyContinue).AG

if ($sensorVersion) {
    Write-CheckResult -Label "Sensor Version" -Value $sensorVersion -Status "OK"
} else {
    Write-CheckResult -Label "Sensor Version" -Value "Unable to read from registry" -Status "WARN"
    # Try alternate method
    $falconCtl = "C:\Program Files\CrowdStrike\CSFalconController.exe"
    if (Test-Path $falconCtl) {
        $versionOutput = & $falconCtl version 2>&1
        Write-CheckResult -Label "Version (via CSFalconController)" -Value $versionOutput
    }
}

# ---------------------------------------------------------------
# 3. Reduced Functionality Mode (RFM)
# ---------------------------------------------------------------
Write-Section "Reduced Functionality Mode"

$rfmState = (Get-ItemProperty -Path $sensorRegPath -ErrorAction SilentlyContinue).ProviderState

if ($null -ne $rfmState) {
    if ($rfmState -eq 0) {
        Write-CheckResult -Label "RFM Status" -Value "Normal (not in RFM)" -Status "OK"
    } else {
        Write-CheckResult -Label "RFM Status" -Value "ACTIVE - Sensor in Reduced Functionality Mode" -Status "FAIL"
    }
} else {
    Write-CheckResult -Label "RFM Status" -Value "Unable to determine" -Status "WARN"
}

# ---------------------------------------------------------------
# 4. CID and AID
# ---------------------------------------------------------------
Write-Section "Customer ID (CID) and Agent ID (AID)"

$simRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Sim"

$cid = (Get-ItemProperty -Path $simRegPath -ErrorAction SilentlyContinue).CU
if ($cid) {
    Write-CheckResult -Label "Customer ID (CID)" -Value $cid -Status "OK"
} else {
    Write-CheckResult -Label "Customer ID (CID)" -Value "Unable to read" -Status "WARN"
}

$aid = (Get-ItemProperty -Path $simRegPath -ErrorAction SilentlyContinue).AG
if ($aid) {
    Write-CheckResult -Label "Agent ID (AID)" -Value $aid -Status "OK"
} else {
    Write-CheckResult -Label "Agent ID (AID)" -Value "Unable to read" -Status "WARN"
}

# ---------------------------------------------------------------
# 5. Last Connection Time
# ---------------------------------------------------------------
Write-Section "Last Connection"

$lastConnectPath = "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default"
$lastConnect = (Get-ItemProperty -Path $lastConnectPath -ErrorAction SilentlyContinue).LastConnectTime

if ($lastConnect) {
    Write-CheckResult -Label "Last Connection" -Value $lastConnect
} else {
    Write-CheckResult -Label "Last Connection" -Value "Unable to determine from registry" -Status "WARN"
}

# ---------------------------------------------------------------
# 6. Cloud Connectivity
# ---------------------------------------------------------------
Write-Section "Cloud Connectivity"

$endpoints = @(
    @{ Host = "ts01-b.cloudsink.net";     Port = 443; Description = "Sensor cloud (primary)" },
    @{ Host = "lfodown01-b.cloudsink.net"; Port = 443; Description = "Sensor updates" }
)

foreach ($ep in $endpoints) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $asyncResult = $tcp.BeginConnect($ep.Host, $ep.Port, $null, $null)
        $wait = $asyncResult.AsyncWaitHandle.WaitOne(5000, $false)
        if ($wait -and $tcp.Connected) {
            Write-CheckResult -Label $ep.Description -Value "$($ep.Host):$($ep.Port) - Reachable" -Status "OK"
        } else {
            Write-CheckResult -Label $ep.Description -Value "$($ep.Host):$($ep.Port) - UNREACHABLE" -Status "FAIL"
        }
        $tcp.Close()
    } catch {
        Write-CheckResult -Label $ep.Description -Value "$($ep.Host):$($ep.Port) - ERROR: $($_.Exception.Message)" -Status "FAIL"
    }
}

# ---------------------------------------------------------------
# 7. Sensor Configuration
# ---------------------------------------------------------------
Write-Section "Sensor Configuration (Registry)"

$configPaths = @(
    "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default",
    "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Operational"
)

foreach ($path in $configPaths) {
    $props = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
    if ($props) {
        Write-Output ""
        Write-Output "  Registry: $path"
        Write-Output "  $('-' * 50)"
        $props.PSObject.Properties | Where-Object {
            $_.Name -notmatch '^PS' -and $_.Name -ne ''
        } | ForEach-Object {
            $val = if ($_.Value -is [byte[]]) {
                ($_.Value | ForEach-Object { $_.ToString("X2") }) -join " "
            } else {
                $_.Value
            }
            Write-Output "    $($_.Name) = $val"
        }
    }
}

# ---------------------------------------------------------------
# Summary
# ---------------------------------------------------------------
Write-Section "Summary"

$issues = @()
if (-not $csService -or $csService.Status -ne "Running") { $issues += "CSFalconService not running" }
if ($rfmState -and $rfmState -ne 0) { $issues += "Sensor in Reduced Functionality Mode" }
if (-not $cid) { $issues += "CID not found" }
if (-not $aid) { $issues += "AID not found" }

if ($issues.Count -eq 0) {
    Write-Output "  No issues detected. Sensor appears healthy."
} else {
    Write-Output "  Issues found:"
    foreach ($issue in $issues) {
        Write-Output "    - $issue"
    }
}

Write-Output ""
Write-Output "Health check complete."
