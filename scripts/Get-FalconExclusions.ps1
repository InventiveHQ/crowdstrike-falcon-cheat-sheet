<#
.SYNOPSIS
    Reads and reports on CrowdStrike Falcon exclusion configuration.

.DESCRIPTION
    Retrieves the current Falcon exclusion settings from the Windows registry,
    displays applied exclusions, and optionally compares them against the JSON
    exclusion templates included in this repository.

.PARAMETER TemplatePath
    Path to a JSON exclusion template file to compare against current exclusions.
    If not specified, the script only displays current exclusions.

.EXAMPLE
    .\Get-FalconExclusions.ps1

    Displays current Falcon exclusions from the registry.

.EXAMPLE
    .\Get-FalconExclusions.ps1 -TemplatePath "..\templates\exclusions-sql-server.json"

    Displays current exclusions and compares against the SQL Server template.

.NOTES
    Author:  Inventive HQ (https://inventivehq.com)
    License: MIT
    Requires: Administrator privileges for registry access
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$TemplatePath
)

$ErrorActionPreference = "SilentlyContinue"

function Write-Section {
    param([string]$Title)
    Write-Output ""
    Write-Output ("=" * 60)
    Write-Output "  $Title"
    Write-Output ("=" * 60)
}

function Write-ExclusionItem {
    param(
        [string]$Type,
        [string]$Value,
        [string]$Status = "APPLIED"
    )
    $prefix = switch ($Status) {
        "APPLIED"  { "[+]" }
        "MISSING"  { "[-]" }
        "EXTRA"    { "[?]" }
        default    { "[.]" }
    }
    Write-Output "  $prefix ($Type) $Value"
}

# ---------------------------------------------------------------
# Header
# ---------------------------------------------------------------
Write-Output ""
Write-Output "CrowdStrike Falcon Exclusion Report"
Write-Output "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Output "Hostname:  $env:COMPUTERNAME"

# ---------------------------------------------------------------
# 1. Read Exclusions from Registry
# ---------------------------------------------------------------
Write-Section "Current Exclusions (from Registry)"

$exclusionRegPaths = @(
    "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default\Exclusions",
    "HKLM:\SOFTWARE\CrowdStrike\Falcon\Exclusions",
    "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Exclusions"
)

$currentExclusions = @{
    PathExclusions      = [System.Collections.ArrayList]@()
    ProcessExclusions   = [System.Collections.ArrayList]@()
    ExtensionExclusions = [System.Collections.ArrayList]@()
}

$foundRegistry = $false

foreach ($basePath in $exclusionRegPaths) {
    if (-not (Test-Path $basePath)) { continue }
    $foundRegistry = $true

    # Path exclusions
    $pathKey = Join-Path $basePath "Paths"
    if (Test-Path $pathKey) {
        $props = Get-ItemProperty -Path $pathKey -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                [void]$currentExclusions.PathExclusions.Add($_.Value)
            }
        }
        # Also check subkeys
        Get-ChildItem -Path $pathKey -ErrorAction SilentlyContinue | ForEach-Object {
            $val = (Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue).'(default)'
            if ($val) { [void]$currentExclusions.PathExclusions.Add($val) }
        }
    }

    # Process exclusions
    $procKey = Join-Path $basePath "Processes"
    if (Test-Path $procKey) {
        $props = Get-ItemProperty -Path $procKey -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                [void]$currentExclusions.ProcessExclusions.Add($_.Value)
            }
        }
        Get-ChildItem -Path $procKey -ErrorAction SilentlyContinue | ForEach-Object {
            $val = (Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue).'(default)'
            if ($val) { [void]$currentExclusions.ProcessExclusions.Add($val) }
        }
    }

    # Extension exclusions
    $extKey = Join-Path $basePath "Extensions"
    if (Test-Path $extKey) {
        $props = Get-ItemProperty -Path $extKey -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                [void]$currentExclusions.ExtensionExclusions.Add($_.Value)
            }
        }
    }
}

if (-not $foundRegistry) {
    Write-Output ""
    Write-Output "  No exclusion registry keys found."
    Write-Output "  Exclusions may be managed entirely via Falcon console (cloud policy)."
    Write-Output ""
    Write-Output "  Checked paths:"
    foreach ($p in $exclusionRegPaths) {
        Write-Output "    - $p"
    }
}

# Display current exclusions
if ($currentExclusions.PathExclusions.Count -gt 0) {
    Write-Output ""
    Write-Output "  Path Exclusions ($($currentExclusions.PathExclusions.Count)):"
    foreach ($exc in $currentExclusions.PathExclusions) {
        Write-ExclusionItem -Type "Path" -Value $exc
    }
}

if ($currentExclusions.ProcessExclusions.Count -gt 0) {
    Write-Output ""
    Write-Output "  Process Exclusions ($($currentExclusions.ProcessExclusions.Count)):"
    foreach ($exc in $currentExclusions.ProcessExclusions) {
        Write-ExclusionItem -Type "Process" -Value $exc
    }
}

if ($currentExclusions.ExtensionExclusions.Count -gt 0) {
    Write-Output ""
    Write-Output "  Extension Exclusions ($($currentExclusions.ExtensionExclusions.Count)):"
    foreach ($exc in $currentExclusions.ExtensionExclusions) {
        Write-ExclusionItem -Type "Extension" -Value $exc
    }
}

$totalCurrent = $currentExclusions.PathExclusions.Count + $currentExclusions.ProcessExclusions.Count + $currentExclusions.ExtensionExclusions.Count
Write-Output ""
Write-Output "  Total exclusions found in registry: $totalCurrent"

# ---------------------------------------------------------------
# 2. Compare Against Template (if provided)
# ---------------------------------------------------------------
if ($TemplatePath) {
    Write-Section "Template Comparison"

    if (-not (Test-Path $TemplatePath)) {
        Write-Output "  ERROR: Template file not found: $TemplatePath"
    } else {
        try {
            $template = Get-Content -Path $TemplatePath -Raw | ConvertFrom-Json
            Write-Output "  Template: $($template.name)"
            Write-Output "  Version:  $($template.version)"
            Write-Output ""

            # Compare path exclusions
            if ($template.exclusions.path_exclusions) {
                Write-Output "  --- Path Exclusions ---"
                foreach ($tmplExc in $template.exclusions.path_exclusions) {
                    $pattern = $tmplExc.pattern
                    $found = $currentExclusions.PathExclusions | Where-Object { $_ -like $pattern -or $pattern -like $_ }
                    if ($found) {
                        Write-ExclusionItem -Type "Path" -Value "$pattern ($($tmplExc.description))" -Status "APPLIED"
                    } else {
                        Write-ExclusionItem -Type "Path" -Value "$pattern ($($tmplExc.description))" -Status "MISSING"
                    }
                }
            }

            # Compare process exclusions
            if ($template.exclusions.process_exclusions) {
                Write-Output ""
                Write-Output "  --- Process Exclusions ---"
                foreach ($tmplExc in $template.exclusions.process_exclusions) {
                    $proc = $tmplExc.process
                    $found = $currentExclusions.ProcessExclusions | Where-Object { $_ -eq $proc -or $_ -like "*\$proc" }
                    if ($found) {
                        Write-ExclusionItem -Type "Process" -Value "$proc ($($tmplExc.description))" -Status "APPLIED"
                    } else {
                        Write-ExclusionItem -Type "Process" -Value "$proc ($($tmplExc.description))" -Status "MISSING"
                    }
                }
            }

            # Compare extension exclusions
            if ($template.exclusions.file_extension_exclusions) {
                Write-Output ""
                Write-Output "  --- File Extension Exclusions ---"
                foreach ($tmplExc in $template.exclusions.file_extension_exclusions) {
                    $ext = $tmplExc.extension
                    $found = $currentExclusions.ExtensionExclusions | Where-Object { $_ -eq $ext -or $_ -eq $ext.TrimStart("*") }
                    if ($found) {
                        Write-ExclusionItem -Type "Extension" -Value "$ext ($($tmplExc.description))" -Status "APPLIED"
                    } else {
                        Write-ExclusionItem -Type "Extension" -Value "$ext ($($tmplExc.description))" -Status "MISSING"
                    }
                }
            }

            # Summary counts
            $tmplTotal = 0
            $missingCount = 0
            if ($template.exclusions.path_exclusions) { $tmplTotal += $template.exclusions.path_exclusions.Count }
            if ($template.exclusions.process_exclusions) { $tmplTotal += $template.exclusions.process_exclusions.Count }
            if ($template.exclusions.file_extension_exclusions) { $tmplTotal += $template.exclusions.file_extension_exclusions.Count }

            Write-Output ""
            Write-Output "  Template defines $tmplTotal exclusions."
            Write-Output "  Legend: [+] Applied  [-] Missing  [?] Extra (not in template)"

        } catch {
            Write-Output "  ERROR: Failed to parse template: $($_.Exception.Message)"
        }
    }
}

# ---------------------------------------------------------------
# Summary
# ---------------------------------------------------------------
Write-Section "Notes"
Write-Output "  - Most Falcon exclusions are managed via cloud policy in the Falcon console."
Write-Output "  - Local registry exclusions are only present if set via installer flags or GPO."
Write-Output "  - Use the Falcon console (Configuration > Prevention Policies > Exclusions)"
Write-Output "    for the authoritative view of applied exclusions."
Write-Output "  - To compare against a template, re-run with -TemplatePath parameter."
Write-Output ""
Write-Output "Report complete."
