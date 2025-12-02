# Lookup Files

This folder contains all CSV lookup files required by the LOTL detection framework.

## Files

| File | Records | Purpose | Update Frequency |
|------|---------|---------|------------------|
| `lolbins.csv` | 20 | LOLBin identification and categories | Monthly |
| `signature_scores.csv` | 12 | Malicious command pattern signatures | Weekly |
| `parent_child_anomalies.csv` | 19 | Suspicious process parent-child pairs | Monthly |
| `assets.csv` | 23 | Host/asset context and criticality | Daily |
| `identities.csv` | 20 | User context and privilege levels | Daily |
| `baseline_stats.csv` | 43 | Statistical baselines per user/binary | Daily |
| `change_windows.csv` | 2 | Maintenance window definitions | As needed |
| `threat_intel.csv` | 20 | IOC indicators for threat matching | Hourly |

## Upload to Splunk

1. Navigate to **Settings → Lookups → Lookup table files**
2. Click **Add new**
3. Select destination app: `search`
4. Upload each CSV file
5. Verify the lookup is available:

```spl
| inputlookup lolbins.csv | head 5
```

## Schema Reference

### lolbins.csv
```
binary_name,category,risk_base,is_lolbin,legitimate_use
certutil.exe,download,30,true,Certificate management
powershell.exe,scripting,15,true,Administration
```

### signature_scores.csv
```
sig_name,risk_score,mitre_id,description
certutil_download,60,T1105,Certutil downloading file
ntdsutil_ifm,80,T1003.003,NTDS.dit extraction
```

### parent_child_anomalies.csv
```
parent_name,child_name,is_anomaly,risk_score,description
WINWORD.EXE,POWERSHELL.EXE,true,50,Word spawning PowerShell
EXCEL.EXE,CMD.EXE,true,50,Excel spawning cmd
```

### assets.csv
```
hostname,criticality,role,is_domain_controller,risk_modifier
DC01,critical,domain_controller,true,2.0
SQL01,high,database,false,1.5
```

### identities.csv
```
username,privilege,is_service_account,is_new_account
admin.david,domain_admin,false,false
svc_backup,service_account,true,false
```

### baseline_stats.csv
```
username,binary_name,avg_daily_exec,stdev_daily_exec
admin.david,powershell.exe,15.2,3.4
user.yael,certutil.exe,0.0,0.0
```

### change_windows.csv
```
window_name,day_of_week,start_time,end_time,risk_reduction
Thursday_Night,4,22:00,24:00,10
Friday_Morning,5,00:00,06:00,10
```

### threat_intel.csv
```
ioc_type,ioc_value,threat_actor,confidence,severity,description
domain,malicious-domain.com,APT29,high,critical,C2 domain
ip,192.168.100.50,Generic,medium,high,Known bad IP
```

## Customization

For your environment, you should update:

1. **assets.csv** - Add your actual hosts and criticality levels
2. **identities.csv** - Add your users and privilege levels
3. **threat_intel.csv** - Integrate with your TI platform
4. **baseline_stats.csv** - Generate from historical data

## Note

The sample data provided is for demonstration purposes. In production:

- assets.csv should be synced with your CMDB
- identities.csv should be synced with Active Directory
- baseline_stats.csv should be generated from historical execution data
- threat_intel.csv should be fed from your TI platform (MISP, ThreatConnect, etc.)
