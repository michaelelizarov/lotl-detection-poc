# LOTL Detection Framework - Complete Reference (Final)

## Overview

This framework implements 12 detection checks for Living-Off-The-Land attacks, using a risk-based scoring system to automatically triage alerts.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         LOTL DETECTION PIPELINE                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  EVENT IN (Sysmon EID 1)                                                    │
│      │                                                                      │
│      ▼                                                                      │
│  ┌─────────────────┐                                                        │
│  │ 1. LOLBin?      │ ──No──▶ EXIT (not relevant)                           │
│  └────────┬────────┘                                                        │
│           │ Yes                                                             │
│           ▼                                                                 │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    PARALLEL ENRICHMENT CHECKS                        │   │
│  ├─────────────────────────────────────────────────────────────────────┤   │
│  │  2. Signature     3. Parent-Child    4. Renamed Binary               │   │
│  │  5. Host Context  6. User Context    7. Time Context                 │   │
│  │  8. Path Context  9. Cmd Length     10. Statistical Baseline         │   │
│  │ 11. Threat Intel                                                     │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│           │                                                                 │
│           ▼                                                                 │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │ 12. RISK AGGREGATION                                                 │   │
│  │     total_risk = Σ(all checks) × host_modifier                      │   │
│  │                                                                      │   │
│  │     ≥100 → ESCALATE_IR       40-69 → TIER1_INVESTIGATE              │   │
│  │     70-99 → TIER2_INVESTIGATE   20-39 → TIER1_REVIEW                │   │
│  │                                  <20 → AUTO_CLOSE                    │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Detection Checks Summary

| # | Check | Risk Range | Data Source |
|---|-------|------------|-------------|
| 1 | LOLBin Identification | Filter | lolbins.csv |
| 2 | Signature Matching | +40 to +80 (stackable) | signature_scores.csv |
| 3 | Parent-Child Analysis | +40 to +50 | parent_child_anomalies.csv |
| 4 | Binary Renamed | +50 | Sysmon OriginalFileName |
| 5 | Host Context | +0 to +30, ×1.0-2.0 | assets.csv |
| 6 | User Context | +0 to +35 | identities.csv |
| 7 | Time Context | -10 to +15 | Event timestamp |
| 8 | Path Context | +0 to +20 | Image path |
| 9 | Command-Line Length | +0 to +25 | CommandLine field |
| 10 | Statistical Baseline | +0 to +25 | baseline_stats.csv |
| 11 | Threat Intelligence | +0 to +70 | threat_intel.csv |
| 12 | Risk Aggregation | Decision | All above |

---

## Check Details

### Check 1: LOLBin Identification

**Purpose:** Filter to only analyze known Living-Off-The-Land binaries.

**Lookup:** `lolbins.csv`

```
binary_name,category,risk_base,is_lolbin,legitimate_use
certutil.exe,download,30,true,Certificate management
powershell.exe,scripting,15,true,Administration
```

---

### Check 2: Signature Matching (Stackable)

**Purpose:** Detect known malicious command patterns. Multiple signatures can match and stack their scores.

**Implementation:** Uses MV field + lookup for clean, maintainable code.

**Lookup:** `signature_scores.csv`

| sig_name | risk_score | mitre_id | description |
|----------|------------|----------|-------------|
| certutil_download | 60 | T1105 | Certutil downloading file |
| ntdsutil_ifm | 80 | T1003.003 | NTDS.dit extraction |
| ps_encoded | 45 | T1059.001 | PowerShell encoded command |
| ps_hidden | 50 | T1059.001 | PowerShell hidden window |
| mshta_url | 60 | T1218.005 | MSHTA loading remote HTA |
| wmic_remote | 45 | T1047 | WMIC remote execution |

**Example:** A command matching both `ps_encoded` and `ps_hidden` gets 45 + 50 = 95 risk.

---

### Check 3: Parent-Child Analysis

**Purpose:** Detect suspicious process lineage (e.g., Word spawning PowerShell).

**Lookup:** `parent_child_anomalies.csv` (all uppercase)

| parent_name | child_name | risk_score | description |
|-------------|------------|------------|-------------|
| WINWORD.EXE | POWERSHELL.EXE | 50 | Word spawning PowerShell |
| EXCEL.EXE | CMD.EXE | 50 | Excel spawning cmd |
| SVCHOST.EXE | POWERSHELL.EXE | 40 | Service spawning PowerShell |

---

### Check 4: Binary Renamed

**Purpose:** Detect masquerading (e.g., PowerShell renamed to svchost.exe).

**Logic:** Compare `binary_name` vs `OriginalFileName` from Sysmon.

**Risk:** +50 if mismatch detected.

---

### Check 5: Host Context

**Purpose:** Prioritize based on asset criticality.

**Lookup:** `assets.csv`

| Criticality | Risk Add | Multiplier |
|-------------|----------|------------|
| critical | +30 | ×2.0 |
| high | +20 | ×1.5 |
| standard | +0 | ×1.0 |
| unknown | +10 | ×1.0 |

---

### Check 6: User Context

**Purpose:** Evaluate user privilege and detect anomalies.

**Lookup:** `identities.csv`

| Privilege | Risk Add |
|-----------|----------|
| domain_admin | +25 |
| local_admin | +15 |
| service_account (interactive) | +30 |
| standard | +0 |
| new_account (<30 days) | +15 |

---

### Check 7: Time Context

**Purpose:** Flag after-hours activity, reduce risk during change windows.

| Condition | Risk Add |
|-----------|----------|
| Business hours (08:00-18:00, Sun-Thu) | +0 |
| Off hours | +15 |
| Change window | -10 |

---

### Check 8: Path Context

**Purpose:** Flag execution from suspicious directories.

| Path Pattern | Risk Add |
|--------------|----------|
| \Temp\, \AppData\, \Downloads\ | +20 |
| Normal paths | +0 |

---

### Check 9: Command-Line Length

**Purpose:** Detect obfuscated/encoded payloads.

| Length | Risk Add |
|--------|----------|
| > 1000 chars | +25 |
| > 500 chars | +15 |
| > 200 chars | +5 |
| ≤ 200 chars | +0 |

---

### Check 10: Statistical Baseline

**Purpose:** Detect anomalous behavior per user/binary combination.

**Lookup:** `baseline_stats.csv`

| Condition | Risk Add |
|-----------|----------|
| First-time binary for user | +25 |
| Z-score > 3 | +20 |
| Z-score 2-3 | +10 |
| Normal | +0 |

---

### Check 11: Threat Intelligence

**Purpose:** Match against known-bad IOCs (domains, IPs, URLs).

**Lookup:** `threat_intel.csv`

| Confidence + Severity | Risk Add | Action |
|-----------------------|----------|--------|
| High + Critical | +70 | Force escalate |
| Medium + Critical | +55 | - |
| High + High | +40 | - |
| Any match | +25 | - |

---

### Check 12: Risk Aggregation

**Formula:**
```
total_risk = (sig + pc + rename + host + user + svc_int + new_acct + time + path + cmd_len + stats + ti) × host_modifier
```

**Thresholds:**

| Total Risk | Action | SLA |
|------------|--------|-----|
| ≥100 OR TI Critical | ESCALATE_IR | Immediate |
| 70-99 | TIER2_INVESTIGATE | 1 hour |
| 40-69 | TIER1_INVESTIGATE | 4 hours |
| 20-39 | TIER1_REVIEW | 8 hours |
| <20 | AUTO_CLOSE | N/A |

---

## Lookup Tables Reference

| File | Records | Update Frequency |
|------|---------|------------------|
| lolbins.csv | 20 | Monthly |
| signature_scores.csv | 12 | Weekly |
| parent_child_anomalies.csv | 19 | Monthly |
| assets.csv | 23 | Daily |
| identities.csv | 20 | Daily |
| baseline_stats.csv | 43 | Daily |
| change_windows.csv | 2 | As needed |
| threat_intel.csv | 20 | Hourly |

---

## Expected Test Results (Verified ✅)

### True Positives (Should Escalate)

| ID | Scenario | Risk | Action | Risk Factors |
|----|----------|------|--------|--------------|
| TP-4 | ntdsutil on DC at 3 AM | 350 | ESCALATE_IR | Sig(80) Host(30) User(25) Time(15) Stats(25) |
| TP-2 | Word→PowerShell encoded | 160 | ESCALATE_IR | Sig(95) PC(50) CmdLen(5) Stats(10) |
| TP-1 | Certutil download + TI match | 170 | ESCALATE_IR | Sig(60) Time(15) Stats(25) TI(70) |
| TP-7 | MSHTA + TI match | 170 | ESCALATE_IR | Sig(60) Time(15) Stats(25) TI(70) |

### False Positives (Should Auto-Close)

| ID | Scenario | Risk | Action |
|----|----------|------|--------|
| FP | Normal PS by engineer | 0 | AUTO_CLOSE |
| FP | Service account scheduled wmic | <20 | AUTO_CLOSE |

---

## Quick Reference

### Risk Score Ranges

| Range | Action | Color |
|-------|--------|-------|
| ≥100 | ESCALATE_IR | 🔴 |
| 70-99 | TIER2_INVESTIGATE | 🟠 |
| 40-69 | TIER1_INVESTIGATE | 🟡 |
| 20-39 | TIER1_REVIEW | 🔵 |
| <20 | AUTO_CLOSE | 🟢 |

### Top Risk Contributors

| Check | Max Risk |
|-------|----------|
| TI Match (Critical) | +70 |
| NTDS Signature | +80 |
| Parent-Child | +50 |
| Binary Renamed | +50 |
| Host Modifier | ×2.0 |
