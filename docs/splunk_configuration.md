# LOTL Detection - Splunk Configuration (Final Release)

## Overview

This document contains the complete Splunk implementation for LOTL detection with all 12 checks.

**Version:** Final Release  
**Last Updated:** November 2025  
**Tested:** ✅ All checks verified working

---

## Required Lookup Tables (9 files)

| Lookup | Purpose | Records |
|--------|---------|---------|
| lolbins.csv | LOLBin identification | 20 |
| signature_scores.csv | Signature risk scores | 12 |
| parent_child_anomalies.csv | Process tree anomalies | 19 |
| assets.csv | Host context | 23 |
| identities.csv | User context | 20 |
| baseline_stats.csv | Statistical baselines | 43 |
| change_windows.csv | Maintenance windows | 2 |
| threat_intel.csv | IOC matching | 20 |

---

## The Mega Detection Search

### For POC (using inputlookup)

```spl
| inputlookup sysmon_events.csv 
| eval _time=strptime(_time,"%Y-%m-%dT%H:%M:%S") 
| eval dest_host = coalesce(dest_host, host) 
| eval binary_name = lower(mvindex(split(Image, "\\"), -1)) 
| eval parent_name = lower(mvindex(split(ParentImage, "\\"), -1)) 

``` ========================================= ```
``` CHECK 1: LOLBIN IDENTIFICATION           ```
``` ========================================= ```

| lookup lolbins.csv binary_name OUTPUT is_lolbin, category as lolbin_category 
| where is_lolbin="true" 

``` ========================================= ```
``` CHECK 2: SIGNATURE MATCHING (Stackable)  ```
``` ========================================= ```

| eval sig_matches = mvappend(
    if(match(CommandLine, "(?i)certutil.*(-urlcache|-verifyctl)"), "certutil_download", null()),
    if(match(CommandLine, "(?i)certutil.*-decode"), "certutil_decode", null()),
    if(match(CommandLine, "(?i)powershell.*(-enc|-encodedcommand)"), "ps_encoded", null()),
    if(match(CommandLine, "(?i)powershell.*downloadstring"), "ps_download", null()),
    if(match(CommandLine, "(?i)powershell.*-nop.*-w\s+hidden"), "ps_hidden", null()),
    if(match(CommandLine, "(?i)ntdsutil.*(ifm|snapshot|activate\s+instance)"), "ntdsutil_ifm", null()),
    if(match(CommandLine, "(?i)netsh.*portproxy.*add"), "netsh_portproxy", null()),
    if(match(CommandLine, "(?i)wevtutil.*cl.*(security|system)"), "wevtutil_clear", null()),
    if(match(CommandLine, "(?i)mshta.*http"), "mshta_url", null()),
    if(match(CommandLine, "(?i)regsvr32.*(scrobj|/s.*/n.*/u.*/i)"), "regsvr32_scrobj", null()),
    if(match(CommandLine, "(?i)wmic.*/node:"), "wmic_remote", null()),
    if(match(CommandLine, "(?i)bitsadmin.*(/transfer|/addfile)"), "bitsadmin_transfer", null())
)
| eval sig_matches = mvfilter(isnotnull(sig_matches)) 
| lookup signature_scores.csv sig_name as sig_matches OUTPUT risk_score as sig_risk_each, mitre_id as sig_mitre_each 

``` Sum MV field (Splunk has no mvsum, using workaround) ```
| eval signature_risk = if(isnotnull(sig_risk_each), 
    coalesce(tonumber(mvindex(sig_risk_each, 0)), 0) + 
    coalesce(tonumber(mvindex(sig_risk_each, 1)), 0) + 
    coalesce(tonumber(mvindex(sig_risk_each, 2)), 0) + 
    coalesce(tonumber(mvindex(sig_risk_each, 3)), 0),
    0) 
| eval signature_matched = if(signature_risk > 0, 1, 0) 
| eval signature_mitre = mvjoin(sig_mitre_each, ", ")

``` ========================================= ```
``` CHECK 3: PARENT-CHILD ANALYSIS           ```
``` ========================================= ```

| eval parent_name_upper = upper(parent_name) 
| eval binary_name_upper = upper(binary_name) 
| lookup parent_child_anomalies.csv parent_name as parent_name_upper child_name as binary_name_upper 
    OUTPUT is_anomaly as parent_child_anomaly, risk_score as parent_child_risk, description as parent_child_desc 
| eval parent_child_risk = coalesce(parent_child_risk, 0) 
| eval parent_child_anomaly = coalesce(parent_child_anomaly, "false") 

``` ========================================= ```
``` CHECK 4: BINARY RENAMED                  ```
``` ========================================= ```

| eval binary_renamed = if(lower(binary_name) != lower(OriginalFileName) AND isnotnull(OriginalFileName) AND OriginalFileName != "", 1, 0) 
| eval renamed_risk = if(binary_renamed=1, 50, 0) 

``` ========================================= ```
``` CHECK 5: HOST CONTEXT                    ```
``` ========================================= ```

| lookup assets.csv hostname as dest_host 
    OUTPUT criticality as host_criticality, role as host_role, is_domain_controller, risk_modifier as host_risk_modifier 
| eval host_criticality = coalesce(host_criticality, "unknown") 
| eval host_risk_modifier = coalesce(host_risk_modifier, 1.0) 
| eval host_context_risk = case(
    host_criticality="critical", 30,
    host_criticality="high", 20,
    host_criticality="standard", 0,
    1=1, 10) 

``` ========================================= ```
``` CHECK 6: USER CONTEXT                    ```
``` ========================================= ```

| lookup identities.csv username as User 
    OUTPUT privilege as user_privilege, is_service_account, is_new_account 
| eval user_privilege = coalesce(user_privilege, "unknown") 
| eval user_context_risk = case(
    user_privilege="domain_admin", 25,
    user_privilege="local_admin", 15,
    user_privilege="standard", 0,
    1=1, 10) 

``` Service account running interactive shell (exclude simple commands) ```
| eval service_interactive_risk = if(
    is_service_account="true" AND 
    match(lower(binary_name), "powershell|cmd") AND
    NOT match(CommandLine, "(?i)^cmd\.exe\s+/c\s+(dir|echo|ping|ipconfig|whoami)"),
    30, 0) 
| eval new_account_risk = if(is_new_account="true", 15, 0) 

``` ========================================= ```
``` CHECK 7: TIME CONTEXT                    ```
``` ========================================= ```

| eval hour = tonumber(strftime(_time, "%H")) 
| eval day_of_week = tonumber(strftime(_time, "%w")) 
| eval is_business_hours = if(hour >= 8 AND hour < 18 AND day_of_week >= 0 AND day_of_week <= 4, 1, 0) 
| eval is_change_window = if((day_of_week=4 AND hour >= 22) OR (day_of_week=5 AND hour < 6), 1, 0) 
| eval time_context_risk = case(
    is_change_window=1, -10,
    is_business_hours=0, 15,
    1=1, 0) 

``` ========================================= ```
``` CHECK 8: PATH CONTEXT                    ```
``` ========================================= ```

| eval suspicious_path = if(match(Image, "(?i)\\\\(temp|tmp|appdata|downloads)\\\\"), 1, 0) 
| eval path_risk = if(suspicious_path=1, 20, 0) 

``` ========================================= ```
``` CHECK 9: COMMAND-LINE LENGTH             ```
``` ========================================= ```

| eval cmd_length = len(CommandLine) 
| eval cmd_length_risk = case(
    cmd_length > 1000, 25,
    cmd_length > 500, 15,
    cmd_length > 200, 5,
    1=1, 0) 

``` ========================================= ```
``` CHECK 10: STATISTICAL BASELINE           ```
``` ========================================= ```

| lookup baseline_stats.csv username as User, binary_name 
    OUTPUT avg_daily_exec, stdev_daily_exec 
| eval avg_daily_exec = coalesce(avg_daily_exec, 0) 
| eval stdev_daily_exec = coalesce(stdev_daily_exec, 0) 
| eval z_score = if(stdev_daily_exec > 0, (1 - avg_daily_exec) / stdev_daily_exec, 0) 
| eval stats_anomaly = case(
    avg_daily_exec=0 AND stdev_daily_exec=0, "first_time_binary",
    z_score > 3, "high_deviation",
    z_score > 2, "moderate_deviation",
    1=1, "normal") 
| eval stats_risk = case(
    stats_anomaly="first_time_binary", 25,
    stats_anomaly="high_deviation", 20,
    stats_anomaly="moderate_deviation", 10,
    1=1, 0) 

``` ========================================= ```
``` CHECK 11: THREAT INTELLIGENCE            ```
``` ========================================= ```

| rex field=CommandLine "https?://(?<extracted_domain>[^/\s\"']+)" 
| rex field=CommandLine "https?://(?<extracted_url>[^\s\"']+)" 
| rex field=CommandLine "(?<extracted_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})" 

| lookup threat_intel.csv ioc_value as extracted_domain OUTPUT 
    threat_actor as ti_domain_actor, malware_family as ti_domain_malware,
    confidence as ti_domain_confidence, severity as ti_domain_severity, 
    description as ti_domain_desc 

| lookup threat_intel.csv ioc_value as extracted_ip OUTPUT 
    threat_actor as ti_ip_actor, confidence as ti_ip_confidence, 
    severity as ti_ip_severity 

| lookup threat_intel.csv ioc_value as extracted_url OUTPUT 
    threat_actor as ti_url_actor, confidence as ti_url_confidence, 
    severity as ti_url_severity 

| eval ti_matched = if(isnotnull(ti_domain_actor) OR isnotnull(ti_ip_actor) OR isnotnull(ti_url_actor), 1, 0) 
| eval ti_threat_actor = coalesce(ti_domain_actor, ti_ip_actor, ti_url_actor, "N/A") 
| eval ti_confidence = coalesce(ti_domain_confidence, ti_ip_confidence, ti_url_confidence, "N/A") 
| eval ti_severity = coalesce(ti_domain_severity, ti_ip_severity, ti_url_severity, "N/A") 
| eval ti_description = coalesce(ti_domain_desc, "") 
| eval ti_ioc = coalesce(extracted_url, extracted_domain, extracted_ip, "") 

| eval ti_risk = case(
    ti_matched=1 AND ti_severity="critical" AND ti_confidence="high", 70,
    ti_matched=1 AND ti_severity="critical", 55,
    ti_matched=1 AND ti_severity="high", 40,
    ti_matched=1, 25,
    1=1, 0) 

| eval ti_escalate = if(ti_matched=1 AND ti_severity="critical" AND ti_confidence="high", 1, 0) 

``` ========================================= ```
``` CHECK 12: RISK AGGREGATION & DECISION    ```
``` ========================================= ```

| eval total_risk = signature_risk + parent_child_risk + renamed_risk +
    host_context_risk + user_context_risk + service_interactive_risk +
    new_account_risk + time_context_risk + path_risk + cmd_length_risk +
    stats_risk + ti_risk 

| eval total_risk = round(total_risk * host_risk_modifier, 0) 

| eval action = case(
    ti_escalate=1, "ESCALATE_IR",
    total_risk >= 100, "ESCALATE_IR",
    total_risk >= 70, "TIER2_INVESTIGATE",
    total_risk >= 40, "TIER1_INVESTIGATE",
    total_risk >= 20, "TIER1_REVIEW",
    1=1, "AUTO_CLOSE") 

| eval severity = case(
    total_risk >= 100, "critical",
    total_risk >= 70, "high",
    total_risk >= 40, "medium",
    total_risk >= 20, "low",
    1=1, "informational") 

``` Build risk factors summary ```
| eval risk_factors = mvappend(
    if(signature_risk > 0, "Sig(" + tostring(signature_risk) + ")", null()),
    if(parent_child_risk > 0, "PC(" + tostring(parent_child_risk) + ")", null()),
    if(renamed_risk > 0, "Rename(" + tostring(renamed_risk) + ")", null()),
    if(host_context_risk > 0, "Host(" + tostring(host_context_risk) + ")", null()),
    if(user_context_risk > 0, "User(" + tostring(user_context_risk) + ")", null()),
    if(service_interactive_risk > 0, "SvcInt(" + tostring(service_interactive_risk) + ")", null()),
    if(new_account_risk > 0, "NewAcct(" + tostring(new_account_risk) + ")", null()),
    if(time_context_risk != 0, "Time(" + tostring(time_context_risk) + ")", null()),
    if(path_risk > 0, "Path(" + tostring(path_risk) + ")", null()),
    if(cmd_length_risk > 0, "CmdLen(" + tostring(cmd_length_risk) + ")", null()),
    if(stats_risk > 0, "Stats(" + tostring(stats_risk) + ")", null()),
    if(ti_risk > 0, "TI:" + ti_threat_actor + "(" + tostring(ti_risk) + ")", null())
)
| eval risk_factors = mvjoin(risk_factors, " ") 

``` Output ```
| table _time dest_host User binary_name CommandLine 
    total_risk severity action risk_factors
    signature_matched signature_mitre parent_child_anomaly binary_renamed
    host_criticality user_privilege is_business_hours stats_anomaly
    ti_matched ti_threat_actor ti_ioc
    parent_name parent_child_desc 

| sort 0 -total_risk
```

---

### For Production (using index)

Replace the first two lines with:

```spl
index=sysmon sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventCode=1
| eval dest_host = host
```

---

## Additional Searches

### Critical Alerts Only
```spl
<mega search above>
| where action="ESCALATE_IR"
```

### Investigation Queue
```spl
<mega search above>
| where action IN ("TIER2_INVESTIGATE", "TIER1_INVESTIGATE")
```

### Statistics by Action
```spl
<mega search above>
| stats count by action severity
| sort -count
```

### Top Risk Events
```spl
<mega search above>
| head 20
```

---

## Scheduled Search Configuration

**Name:** LOTL Detection - Real-Time

**Schedule:** Every 5 minutes

**Time Range:** Last 10 minutes

**Alert Condition:** Number of results > 0 where action != "AUTO_CLOSE"

---

## ES Risk Index Integration

To integrate with Splunk Enterprise Security Risk Framework:

```spl
<mega search>
| where action != "AUTO_CLOSE"
| eval risk_object = User
| eval risk_object_type = "user"
| eval risk_score = total_risk
| eval risk_message = "LOTL activity: " + binary_name + " - " + risk_factors
| eval search_name = "LOTL_Detection"
| collect index=risk
```

---

## Verified Test Results

| Scenario | Risk | Action | Risk Factors |
|----------|------|--------|--------------|
| TP-4: ntdsutil on DC | 350 | ESCALATE_IR | Sig(80) Host(30) User(25) Time(15) Stats(25) |
| TP-2: Word→PowerShell | 160 | ESCALATE_IR | Sig(95) PC(50) CmdLen(5) Stats(10) |
| TP-1: certutil + TI | 170 | ESCALATE_IR | Sig(60) Time(15) Stats(25) TI:Generic(70) |
| TP-7: mshta + TI | 170 | ESCALATE_IR | Sig(60) Time(15) Stats(25) TI:Generic(70) |
| Normal PS by engineer | 0 | AUTO_CLOSE | (none) |
