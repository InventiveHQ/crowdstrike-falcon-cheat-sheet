# CrowdStrike Falcon Admin Cheat Sheet

Built by [Inventive HQ](https://inventivehq.com) -- quick-reference commands, exclusion templates, and PowerShell scripts for day-to-day CrowdStrike Falcon administration.

---

## Sensor Management

```powershell
# Check sensor service status
sc query csagent
Get-Service CSFalconService

# Get sensor version
(Get-ItemProperty "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default").AG

# Retrieve Customer ID (CID)
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Sim").CU

# Retrieve Agent ID (AID)
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Sim").AG

# Check Reduced Functionality Mode (RFM)
(Get-ItemProperty "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default").ProviderState
```

## Exclusion Templates

Pre-built exclusion JSON files ready for import or reference:

| Template | Description |
|----------|-------------|
| [SQL Server](templates/exclusions-sql-server.json) | Data files, processes, TempDB, backups, SSAS |
| [SCCM / ConfigMgr](templates/exclusions-sccm.json) | Client cache, distribution point, SMS Executive |
| [Exchange Server](templates/exclusions-exchange.json) | Mailbox DBs, transport queues, Exchange processes |
| [Domain Controller](templates/exclusions-domain-controller.json) | NTDS, SYSVOL, DNS, AD processes |

## Troubleshooting

```powershell
# Restart the sensor
Restart-Service CSFalconService -Force

# Check cloud connectivity
Test-NetConnection ts01-b.cloudsink.net -Port 443
Test-NetConnection lfodown01-b.cloudsink.net -Port 443

# Verify TLS 1.2
[Net.ServicePointManager]::SecurityProtocol -band [Net.SecurityProtocolType]::Tls12

# Check proxy settings applied to the sensor
netsh winhttp show proxy

# View recent Falcon event logs
Get-WinEvent -LogName "CrowdStrike Falcon" -MaxEvents 20 | Format-Table TimeCreated, Message -AutoSize
```

## Health Checks

Run the included PowerShell scripts for automated health and connectivity checks:

| Script | Purpose |
|--------|---------|
| [Get-FalconSensorHealth.ps1](scripts/Get-FalconSensorHealth.ps1) | Full sensor health report -- service, version, RFM, CID/AID, connectivity |
| [Get-FalconExclusions.ps1](scripts/Get-FalconExclusions.ps1) | Read current exclusions from registry and compare against templates |
| [Test-FalconConnectivity.ps1](scripts/Test-FalconConnectivity.ps1) | Test cloud endpoints, proxy, TLS 1.2, DNS resolution |

## Printable Cheat Sheet

See [docs/CHEAT-SHEET.md](docs/CHEAT-SHEET.md) for a condensed, printable quick-reference covering sensor verification, on-demand scanning, API endpoints, prevention policy baselines, and device control GUIDs.

---

## Need Managed EDR?

If you need help deploying, tuning, or migrating CrowdStrike Falcon across your environment, Inventive HQ provides managed EDR services:

**[Managed EDR Migration Services](https://inventivehq.com/services/edr-migration)**

---

## License

[MIT](LICENSE)
