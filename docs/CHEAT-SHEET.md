# CrowdStrike Falcon Admin -- Printable Cheat Sheet

> Quick reference for CrowdStrike Falcon sensor management, scanning, API usage, prevention policies, and device control.

---

## Sensor Verification Commands

### Service Status

```powershell
# Windows
sc query csagent
Get-Service CSFalconService

# Linux
sudo systemctl status falcon-sensor

# macOS
sudo /Applications/Falcon.app/Contents/Resources/falconctl stats
```

### Check Sensor Version

```powershell
# Windows -- from registry
$path = "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default"
(Get-ItemProperty $path).AG

# Linux
sudo /opt/CrowdStrike/falconctl -g --version

# macOS
sudo /Applications/Falcon.app/Contents/Resources/falconctl stats | grep version
```

### Check Reduced Functionality Mode (RFM)

```powershell
# Windows
$path = "HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default"
(Get-ItemProperty $path).ProviderState
# 0 = Normal, 1 = RFM

# Linux
sudo /opt/CrowdStrike/falconctl -g --rfm-state
```

---

## On-Demand Scanning

### Via Falcon Console

1. Navigate to **Endpoint Security > On-Demand Scans**
2. Select target host group or individual hosts
3. Choose scan type: **Quick Scan** or **Full Scan**
4. Click **Start Scan**

### Via CLI (Requires Falcon API)

```powershell
# Trigger on-demand scan via API
$headers = @{
    "Authorization" = "Bearer $token"
    "Content-Type"  = "application/json"
}
$body = @{
    host_ids    = @("aid-goes-here")
    scan_type   = "full"
} | ConvertTo-Json

Invoke-RestMethod -Uri "https://api.crowdstrike.com/ods/entities/scans/v1" `
    -Method POST -Headers $headers -Body $body
```

---

## Common CID / AID Commands

### Retrieve Customer ID (CID)

```powershell
# Windows
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Sim").CU

# Linux
sudo /opt/CrowdStrike/falconctl -g --cid

# macOS
sudo /Applications/Falcon.app/Contents/Resources/falconctl stats | grep customerID
```

### Retrieve Agent ID (AID)

```powershell
# Windows
(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CSAgent\Sim").AG

# Linux
sudo /opt/CrowdStrike/falconctl -g --aid

# macOS
sudo /Applications/Falcon.app/Contents/Resources/falconctl stats | grep agentID
```

---

## Falcon API Quick Reference

Base URL: `https://api.crowdstrike.com`

| Operation | Method | Endpoint |
|-----------|--------|----------|
| Get OAuth2 token | POST | `/oauth2/token` |
| List hosts | GET | `/devices/queries/devices/v1` |
| Host details | GET | `/devices/entities/devices/v2?ids={aid}` |
| List detections | GET | `/detects/queries/detects/v1` |
| Detection details | POST | `/detects/entities/summaries/GET/v1` |
| Contain host | POST | `/devices/entities/devices-actions/v2?action_name=contain` |
| Lift containment | POST | `/devices/entities/devices-actions/v2?action_name=lift_containment` |
| Hide host | POST | `/devices/entities/devices-actions/v2?action_name=hide_host` |
| List prevention policies | GET | `/policy/queries/prevention/v1` |
| RTR session init | POST | `/real-time-response/entities/sessions/v1` |
| Run RTR command | POST | `/real-time-response/entities/command/v1` |
| On-demand scan | POST | `/ods/entities/scans/v1` |

### Authentication Example

```powershell
$tokenResponse = Invoke-RestMethod -Uri "https://api.crowdstrike.com/oauth2/token" `
    -Method POST -ContentType "application/x-www-form-urlencoded" `
    -Body "client_id=$clientId&client_secret=$clientSecret"

$token = $tokenResponse.access_token
```

---

## Prevention Policy Checklist

### Workstations (Recommended Baseline)

| Setting | Value |
|---------|-------|
| Sensor Anti-Malware | Aggressive |
| Cloud Anti-Malware | Aggressive |
| Sensor-based ML | Aggressive |
| Cloud-based ML | Aggressive |
| Script-Based Execution Monitoring | Enabled |
| Interpreter-Only | Enabled |
| On-Write Detection | Enabled |
| Lateral Movement | Enabled |
| USB Insertion Detection | Enabled |
| Exploit Behavior | Enabled |
| Credential Harvesting | Enabled |
| Firmware Attack | Enabled |

### Servers (Recommended Baseline)

| Setting | Value |
|---------|-------|
| Sensor Anti-Malware | Moderate |
| Cloud Anti-Malware | Moderate |
| Sensor-based ML | Moderate |
| Cloud-based ML | Moderate |
| Script-Based Execution Monitoring | Enabled |
| Interpreter-Only | Disabled (review per workload) |
| On-Write Detection | Enabled |
| Lateral Movement | Enabled |
| USB Insertion Detection | Disabled |
| Exploit Behavior | Enabled |
| Credential Harvesting | Enabled |

> **Note**: Server policies should be tuned per role. Apply exclusion templates (SQL Server, Exchange, DC, SCCM) to avoid false positives.

---

## Device Control Quick Reference

### USB Policy Actions

| Action | Effect |
|--------|--------|
| Full Access | No restrictions |
| Read Only | Block writes to removable media |
| No Access | Block all access to the device class |
| Notify Only | Allow access, log event |

### Common Device Class GUIDs

| Device Type | Class GUID |
|-------------|-----------|
| USB Mass Storage | `{36fc9e60-c465-11cf-8056-444553540000}` |
| Portable Devices (MTP) | `{eec5ad98-8080-425f-922a-dabf3de3f69a}` |
| USB Printers | `{28d78fad-5a12-11d1-ae5b-0000f803a8c2}` |
| Bluetooth | `{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}` |
| Imaging Devices | `{6bdd1fc6-810f-11d0-bec7-08002be2092f}` |
| Smart Card Readers | `{50dd5230-ba8a-11d1-bf5d-0000f805f530}` |
| HID (Keyboard/Mouse) | `{745a17a0-74d3-11d0-b6fe-00a0c90f57da}` |
| Network Adapters | `{4d36e972-e325-11ce-bfc1-08002be10318}` |
| CD/DVD/Blu-ray | `{4d36e965-e325-11ce-bfc1-08002be10318}` |

### Creating a Device Control Policy

1. Go to **Endpoint Security > USB Device Control**
2. Create a new policy or clone an existing one
3. Set the **default action** (recommend: **Read Only** for removable storage)
4. Add exceptions by Vendor ID, Product ID, or Serial Number
5. Assign to host groups

---

*Built by [Inventive HQ](https://inventivehq.com)*
