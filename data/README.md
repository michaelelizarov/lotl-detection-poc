# Test Data

This folder contains sample Sysmon events for testing the LOTL detection framework.

## Files

| File | Records | Description |
|------|---------|-------------|
| `sysmon_events.csv` | 3,776 | 7 days of Sysmon Event ID 1 (Process Creation) |

## Test Scenarios

The sample data includes these true positive (TP) scenarios:

| ID | Scenario | Expected Risk | Expected Action |
|----|----------|---------------|-----------------|
| TP-1 | certutil download + TI match | 170 | ESCALATE_IR |
| TP-2 | Word → PowerShell encoded | 175 | ESCALATE_IR |
| TP-3 | Service account interactive shell | 80 | TIER2_INVESTIGATE |
| TP-4 | ntdsutil on Domain Controller | 350 | ESCALATE_IR |
| TP-5 | Renamed PowerShell binary | 90 | TIER2_INVESTIGATE |
| TP-6 | bitsadmin transfer off-hours | 65 | TIER1_INVESTIGATE |
| TP-7 | mshta + TI match | 170 | ESCALATE_IR |

## False Positive Scenarios

The data also includes legitimate activity that should NOT trigger alerts:

- Normal PowerShell usage by IT admins
- Scheduled tasks running during change windows
- Standard system processes

## Loading into Splunk

### Option 1: Upload via UI

1. Settings → Add Data → Upload
2. Select `sysmon_events.csv`
3. Set sourcetype to `csv`
4. Set index to `lotl_poc`

### Option 2: Use inputlookup

```spl
| inputlookup sysmon_events.csv
```

## Generating New Test Data

Use the script in `scripts/generate_data.py` to create new test data:

```bash
cd scripts
python generate_data.py
```

This will generate new events based on the environment configuration in `scripts/environment.json`.

## Data Schema

| Field | Description | Example |
|-------|-------------|---------|
| _time | Event timestamp | 2025-01-15T03:22:15 |
| host | Source hostname | DC01 |
| User | User account | CONTOSO\admin.john |
| Image | Process path | C:\Windows\System32\cmd.exe |
| CommandLine | Full command | cmd.exe /c whoami |
| ParentImage | Parent process path | C:\Windows\explorer.exe |
| OriginalFileName | PE original filename | cmd.exe |
| ProcessId | Process ID | 1234 |
| ParentProcessId | Parent process ID | 5678 |
| IntegrityLevel | Process integrity | High |
| CurrentDirectory | Working directory | C:\Users\admin\ |

## Note

This is synthetic test data for POC purposes. For production testing, use actual Sysmon logs from your environment.
