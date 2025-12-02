# Splunk Webhook Alert Configuration for n8n

This guide explains how to configure Splunk to send LOLBin detection events to n8n via webhook.

## Prerequisites

- Splunk Enterprise or Splunk Cloud with alert actions enabled
- n8n instance running on the same server (or network-accessible)
- Lookup files uploaded to Splunk (`lolbins.csv`)

## Step 1: Upload Lookup Files

Upload `lolbins.csv` to Splunk:

1. Navigate to **Settings → Lookups → Lookup table files**
2. Click **New Lookup Table File**
3. Select destination app (e.g., `search`)
4. Upload `lookups/lolbins.csv`
5. Name it `lolbins.csv`

## Step 2: Create the Saved Search

1. Navigate to **Settings → Searches, reports, and alerts**
2. Click **New Alert**
3. Configure as follows:

### Search Query

For POC testing with CSV:
```spl
| inputlookup sysmon_events.csv
| eval binary_name = lower(mvindex(split(Image, "\\"), -1))
| lookup lolbins.csv binary_name OUTPUT category as lolbin_category, risk_base
| where isnotnull(lolbin_category)
| table _time, host, User, Image, binary_name, lolbin_category, risk_base, CommandLine, ParentImage, OriginalFileName, ProcessId, ParentProcessId, IntegrityLevel, CurrentDirectory
```

For production with live data:
```spl
index=lotl_poc sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventCode=1
| eval binary_name = lower(mvindex(split(Image, "\\"), -1))
| lookup lolbins.csv binary_name OUTPUT category as lolbin_category, risk_base
| where isnotnull(lolbin_category)
| table _time, host, User, Image, binary_name, lolbin_category, risk_base, CommandLine, ParentImage, OriginalFileName, ProcessId, ParentProcessId, IntegrityLevel, CurrentDirectory
```

### Alert Settings

| Setting | Value |
|---------|-------|
| Title | `LOTL Detection - LOLBin Execution` |
| Alert type | Real-time (or scheduled every 1 minute for POC) |
| Trigger condition | Per-Result |
| Trigger | For each result |

## Step 3: Configure Webhook Action

1. Under **Trigger Actions**, click **Add Actions → Webhook**
2. Configure:

| Setting | Value |
|---------|-------|
| URL | `http://localhost:5678/webhook/lotl-detection` |
| Method | POST |

> **Note**: If n8n is on a different server, replace `localhost` with the n8n server IP/hostname.

### Webhook Payload

Splunk sends results as JSON. The default payload structure:

```json
{
  "result": {
    "_time": "2025-11-25T03:22:15.000+02:00",
    "host": "DC01",
    "User": "CONTOSO\\admin.john",
    "Image": "C:\\Windows\\System32\\ntdsutil.exe",
    "binary_name": "ntdsutil.exe",
    "lolbin_category": "credential_access",
    "risk_base": "10",
    "CommandLine": "ntdsutil \"ac i ntds\" \"ifm\" \"create full c:\\temp\\ntds\"",
    "ParentImage": "C:\\Windows\\System32\\cmd.exe",
    "OriginalFileName": "ntdsutil.exe",
    "ProcessId": "4521",
    "ParentProcessId": "3892",
    "IntegrityLevel": "High",
    "CurrentDirectory": "C:\\Windows\\System32\\"
  },
  "sid": "scheduler__admin__search__...",
  "search_name": "LOTL Detection - LOLBin Execution",
  "app": "search",
  "owner": "admin"
}
```

## Step 4: Test the Configuration

### Manual Test

Run the search manually and verify results appear:

```spl
| inputlookup sysmon_events.csv
| eval binary_name = lower(mvindex(split(Image, "\\"), -1))
| lookup lolbins.csv binary_name OUTPUT category as lolbin_category, risk_base
| where isnotnull(lolbin_category)
| head 5
```

### Verify Webhook Delivery

1. Check n8n workflow executions
2. Verify Splunk's `_internal` index for webhook delivery status:

```spl
index=_internal sourcetype=splunkd component=sendmodalert action=webhook
| table _time, status, message
```

## Step 5: Production Considerations

### Rate Limiting

For high-volume environments, consider:

1. **Throttling**: Add throttling to prevent alert storms
   - Settings → Alert → Throttle: Suppress triggering for 60 seconds per host

2. **Summary Indexing**: Aggregate events before sending
   ```spl
   | ... | stats count by host, User, binary_name, lolbin_category
   | where count > 0
   ```

### Security

1. **HTTPS**: Use HTTPS for webhook URL in production
2. **Authentication**: Configure n8n webhook with header authentication
3. **Network Segmentation**: Ensure Splunk can reach n8n endpoint

### Monitoring

Create a dashboard panel to monitor webhook health:

```spl
index=_internal sourcetype=splunkd component=sendmodalert action=webhook
| timechart span=1h count by status
```

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Webhook not firing | Check alert is enabled and trigger conditions are met |
| Connection refused | Verify n8n is running and listening on correct port |
| Empty payload | Ensure search returns results with all required fields |
| Timeout errors | Increase webhook timeout or check n8n performance |

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              SPLUNK                                      │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  Sysmon EID 1 Events                                             │    │
│  │  (index=lotl_poc)                                                │    │
│  └──────────────────────────────┬──────────────────────────────────┘    │
│                                 │                                        │
│                                 ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  Check 1: LOLBin Filter                                          │    │
│  │  - Extract binary_name                                           │    │
│  │  - Lookup against lolbins.csv                                    │    │
│  │  - Match? → Continue                                             │    │
│  └──────────────────────────────┬──────────────────────────────────┘    │
│                                 │                                        │
│                                 ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  Webhook Alert Action                                            │    │
│  │  POST to http://localhost:5678/webhook/lotl-detection            │    │
│  └──────────────────────────────┬──────────────────────────────────┘    │
└─────────────────────────────────┼────────────────────────────────────────┘
                                  │
                                  ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                               n8n                                        │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │  Webhook Trigger → Checks 2-12 → Risk Calculation → Actions      │    │
│  └─────────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────┘
```

## Next Steps

After configuring Splunk, proceed to n8n setup:
- See `../n8n/N8N_SETUP.md` for n8n workflow configuration
- Import `../n8n/lotl_detection_workflow.json` into n8n
