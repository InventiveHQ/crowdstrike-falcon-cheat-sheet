<#
.SYNOPSIS
    Tests network connectivity to CrowdStrike Falcon cloud endpoints.

.DESCRIPTION
    Verifies that the host can reach CrowdStrike cloud services by testing
    TCP connectivity to known endpoints, checking proxy configuration,
    verifying TLS 1.2 availability, and testing DNS resolution.

.EXAMPLE
    .\Test-FalconConnectivity.ps1

    Runs all connectivity tests and displays results.

.EXAMPLE
    .\Test-FalconConnectivity.ps1 -Verbose

    Runs all connectivity tests with detailed output.

.NOTES
    Author:  Inventive HQ (https://inventivehq.com)
    License: MIT
    Requires: Network access (no admin privileges required for basic tests)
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

function Write-TestResult {
    param(
        [string]$Test,
        [string]$Result,
        [string]$Status = "INFO"
    )
    $prefix = switch ($Status) {
        "PASS" { "[PASS]" }
        "FAIL" { "[FAIL]" }
        "WARN" { "[WARN]" }
        default { "[INFO]" }
    }
    Write-Output "  $prefix $Test"
    Write-Output "         $Result"
}

# ---------------------------------------------------------------
# Header
# ---------------------------------------------------------------
Write-Output ""
Write-Output "CrowdStrike Falcon Connectivity Test"
Write-Output "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Output "Hostname:  $env:COMPUTERNAME"

# ---------------------------------------------------------------
# 1. DNS Resolution
# ---------------------------------------------------------------
Write-Section "DNS Resolution"

$dnsTargets = @(
    "ts01-b.cloudsink.net",
    "lfodown01-b.cloudsink.net",
    "falcon.crowdstrike.com",
    "api.crowdstrike.com"
)

$dnsResults = @{}
foreach ($target in $dnsTargets) {
    try {
        $resolved = [System.Net.Dns]::GetHostAddresses($target)
        if ($resolved.Count -gt 0) {
            $ips = ($resolved | ForEach-Object { $_.IPAddressToString }) -join ", "
            Write-TestResult -Test $target -Result "Resolved to: $ips" -Status "PASS"
            $dnsResults[$target] = $true
        } else {
            Write-TestResult -Test $target -Result "No addresses returned" -Status "FAIL"
            $dnsResults[$target] = $false
        }
    } catch {
        Write-TestResult -Test $target -Result "DNS resolution failed: $($_.Exception.Message)" -Status "FAIL"
        $dnsResults[$target] = $false
    }
}

# ---------------------------------------------------------------
# 2. TCP Connectivity (Port 443)
# ---------------------------------------------------------------
Write-Section "TCP Connectivity (Port 443)"

$tcpEndpoints = @(
    @{ Host = "ts01-b.cloudsink.net";      Description = "Sensor cloud (primary)" },
    @{ Host = "lfodown01-b.cloudsink.net";  Description = "Sensor update downloads" },
    @{ Host = "falcon.crowdstrike.com";     Description = "Falcon console" },
    @{ Host = "api.crowdstrike.com";        Description = "Falcon API" }
)

$tcpResults = @{}
foreach ($ep in $tcpEndpoints) {
    $displayName = "$($ep.Description) ($($ep.Host):443)"
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $asyncResult = $tcp.BeginConnect($ep.Host, 443, $null, $null)
        $wait = $asyncResult.AsyncWaitHandle.WaitOne(5000, $false)
        if ($wait -and $tcp.Connected) {
            Write-TestResult -Test $displayName -Result "Connection successful" -Status "PASS"
            $tcpResults[$ep.Host] = $true
        } else {
            Write-TestResult -Test $displayName -Result "Connection timed out (5s)" -Status "FAIL"
            $tcpResults[$ep.Host] = $false
        }
        $tcp.Close()
    } catch {
        Write-TestResult -Test $displayName -Result "Connection failed: $($_.Exception.Message)" -Status "FAIL"
        $tcpResults[$ep.Host] = $false
    }
}

# ---------------------------------------------------------------
# 3. TLS 1.2 Verification
# ---------------------------------------------------------------
Write-Section "TLS Configuration"

# Check current .NET security protocol
$currentProtocol = [Net.ServicePointManager]::SecurityProtocol
Write-TestResult -Test "Current SecurityProtocol" -Result $currentProtocol

$tls12Enabled = ($currentProtocol -band [Net.SecurityProtocolType]::Tls12) -eq [Net.SecurityProtocolType]::Tls12
if ($tls12Enabled) {
    Write-TestResult -Test "TLS 1.2 in SecurityProtocol" -Result "Enabled" -Status "PASS"
} else {
    Write-TestResult -Test "TLS 1.2 in SecurityProtocol" -Result "NOT enabled in current session" -Status "WARN"
}

# Check registry for system-wide TLS 1.2
$tls12ClientPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client"
$tls12Reg = Get-ItemProperty -Path $tls12ClientPath -ErrorAction SilentlyContinue

if ($null -eq $tls12Reg) {
    Write-TestResult -Test "TLS 1.2 Registry (Client)" -Result "Key not present (OS default applies)" -Status "INFO"
} elseif ($tls12Reg.Enabled -eq 1 -or $tls12Reg.DisabledByDefault -eq 0) {
    Write-TestResult -Test "TLS 1.2 Registry (Client)" -Result "Enabled" -Status "PASS"
} else {
    Write-TestResult -Test "TLS 1.2 Registry (Client)" -Result "May be disabled - check Enabled and DisabledByDefault values" -Status "WARN"
}

# Attempt an actual TLS 1.2 handshake
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $request = [Net.HttpWebRequest]::Create("https://ts01-b.cloudsink.net")
    $request.Timeout = 5000
    $request.Method = "HEAD"
    $response = $request.GetResponse()
    Write-TestResult -Test "TLS 1.2 Handshake (ts01-b.cloudsink.net)" -Result "Handshake successful (HTTP $([int]$response.StatusCode))" -Status "PASS"
    $response.Close()
} catch [System.Net.WebException] {
    $innerMsg = $_.Exception.Message
    if ($innerMsg -match "403|401|200|301|302") {
        Write-TestResult -Test "TLS 1.2 Handshake (ts01-b.cloudsink.net)" -Result "TLS handshake succeeded (HTTP error expected: $innerMsg)" -Status "PASS"
    } else {
        Write-TestResult -Test "TLS 1.2 Handshake (ts01-b.cloudsink.net)" -Result "Failed: $innerMsg" -Status "FAIL"
    }
} catch {
    Write-TestResult -Test "TLS 1.2 Handshake (ts01-b.cloudsink.net)" -Result "Failed: $($_.Exception.Message)" -Status "FAIL"
}

# ---------------------------------------------------------------
# 4. Proxy Configuration
# ---------------------------------------------------------------
Write-Section "Proxy Configuration"

# System proxy (WinHTTP)
$winHttpProxy = $null
try {
    $winHttpOutput = netsh winhttp show proxy 2>&1
    $proxyLine = $winHttpOutput | Select-String "Proxy Server"
    if ($proxyLine) {
        $winHttpProxy = ($proxyLine -split ":\s+", 2)[1].Trim()
    }
    if ($winHttpProxy -and $winHttpProxy -ne "(none)") {
        Write-TestResult -Test "WinHTTP Proxy" -Result $winHttpProxy -Status "INFO"
    } else {
        Write-TestResult -Test "WinHTTP Proxy" -Result "Direct connection (no proxy)" -Status "INFO"
    }
} catch {
    Write-TestResult -Test "WinHTTP Proxy" -Result "Unable to query: $($_.Exception.Message)" -Status "WARN"
}

# .NET default proxy
$netProxy = [System.Net.WebRequest]::DefaultWebProxy
if ($netProxy) {
    $proxyUri = $netProxy.GetProxy([Uri]"https://ts01-b.cloudsink.net")
    if ($proxyUri.Host -ne "ts01-b.cloudsink.net") {
        Write-TestResult -Test ".NET Default Proxy" -Result "Proxied via $proxyUri" -Status "INFO"
    } else {
        Write-TestResult -Test ".NET Default Proxy" -Result "Direct (no proxy for CrowdStrike endpoints)" -Status "INFO"
    }
} else {
    Write-TestResult -Test ".NET Default Proxy" -Result "None configured" -Status "INFO"
}

# Environment variable proxy
$envProxy = $env:HTTPS_PROXY
if ($envProxy) {
    Write-TestResult -Test "HTTPS_PROXY env var" -Result $envProxy -Status "INFO"
} else {
    Write-TestResult -Test "HTTPS_PROXY env var" -Result "Not set" -Status "INFO"
}

# Check if Falcon sensor has its own proxy setting
$falconProxyPath = "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Operational"
$falconProxy = (Get-ItemProperty -Path $falconProxyPath -ErrorAction SilentlyContinue).ProxyHost
if ($falconProxy) {
    Write-TestResult -Test "Falcon Sensor Proxy" -Result $falconProxy -Status "INFO"
} else {
    Write-TestResult -Test "Falcon Sensor Proxy" -Result "Not configured (uses system proxy)" -Status "INFO"
}

# ---------------------------------------------------------------
# 5. Summary
# ---------------------------------------------------------------
Write-Section "Summary"

$dnsPass = ($dnsResults.Values | Where-Object { $_ -eq $true }).Count
$dnsFail = ($dnsResults.Values | Where-Object { $_ -eq $false }).Count
$tcpPass = ($tcpResults.Values | Where-Object { $_ -eq $true }).Count
$tcpFail = ($tcpResults.Values | Where-Object { $_ -eq $false }).Count

Write-Output "  DNS:  $dnsPass passed, $dnsFail failed (of $($dnsResults.Count) endpoints)"
Write-Output "  TCP:  $tcpPass passed, $tcpFail failed (of $($tcpResults.Count) endpoints)"
Write-Output "  TLS:  $(if ($tls12Enabled) { 'TLS 1.2 available' } else { 'TLS 1.2 may not be enabled' })"

$overallFail = $dnsFail + $tcpFail
if ($overallFail -eq 0) {
    Write-Output ""
    Write-Output "  All connectivity tests passed."
} else {
    Write-Output ""
    Write-Output "  $overallFail test(s) failed. Review the results above."
    Write-Output ""
    Write-Output "  Common fixes:"
    Write-Output "    - Verify firewall allows outbound TCP 443 to *.cloudsink.net"
    Write-Output "    - If behind a proxy, configure sensor: CSFalconController.exe proxy set <host:port>"
    Write-Output "    - Ensure TLS 1.2 is enabled (Windows 2012 R2+ has it by default)"
    Write-Output "    - Check DNS can resolve cloudsink.net and crowdstrike.com domains"
}

Write-Output ""
Write-Output "Connectivity test complete."
