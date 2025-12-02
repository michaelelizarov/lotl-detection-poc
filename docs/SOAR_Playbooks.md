# LOTL Detection - SOAR Playbook Option

## Overview

This document provides complete SOAR playbook designs as an **alternative implementation** to the SIEM-native approach. While we recommend starting with the Splunk-native implementation, these playbooks can be used if:

1. You need **active containment** (isolate host, disable user)
2. You need **external API enrichment** in real-time
3. You have **multiple SIEMs** and need centralized playbooks
4. You want **visual playbook editing** for non-SPL analysts
5. You need **approval workflows** before taking action

---

## Architecture Comparison

### Option A: SIEM-Native (Recommended for POC)

```
┌─────────────────────────────────────────────────────────────────┐
│                        SPLUNK ONLY                              │
├─────────────────────────────────────────────────────────────────┤
│  Sysmon Events → Mega Search → Risk Score → Action Assignment   │
│                                                                 │
│  ✅ All 12 checks in one search                                 │
│  ✅ Sub-second decisions                                        │
│  ✅ No integration points                                       │
│  ❌ No active containment                                       │
└─────────────────────────────────────────────────────────────────┘
```

### Option B: SIEM + SOAR (For Active Response)

```
┌─────────────────────────────────────────────────────────────────┐
│                     SPLUNK + SOAR                               │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  SPLUNK (Detection)              SOAR (Response)                │
│  ┌─────────────────┐            ┌─────────────────┐            │
│  │ Sysmon Events   │            │ Playbook 1:     │            │
│  │ + Pre-enrichment│───Alert───▶│ Signature Triage│            │
│  │ + Risk Score    │            │        │        │            │
│  │ + Context       │            │        ▼        │            │
│  └─────────────────┘            │ Playbook 2:     │            │
│                                 │ Context Enrich  │            │
│                                 │        │        │            │
│                                 │        ▼        │            │
│                                 │ Playbook 3:     │            │
│                                 │ Risk + Response │            │
│                                 └─────────────────┘            │
│                                                                 │
│  ✅ Active containment (isolate, disable)                       │
│  ✅ External API enrichment                                     │
│  ✅ Approval workflows                                          │
│  ❌ More complexity                                             │
│  ❌ Additional latency                                          │
└─────────────────────────────────────────────────────────────────┘
```

---

## SOAR Playbook Suite Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                         SOAR PLAYBOOK SUITE                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌─────────────────┐                                               │
│  │   SIEM ALERT    │                                               │
│  │   (Splunk)      │                                               │
│  └────────┬────────┘                                               │
│           │                                                         │
│           ▼                                                         │
│  ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐ │
│  │   Playbook 1    │    │   Playbook 2    │    │   Playbook 3    │ │
│  │   SIGNATURE     │───▶│   CONTEXTUAL    │───▶│   RISK + TI     │ │
│  │   TRIAGE        │    │   ENRICHMENT    │    │   AGGREGATION   │ │
│  │                 │    │                 │    │                 │ │
│  │ • LOLBin check  │    │ • Host context  │    │ • Stats check   │ │
│  │ • Signatures    │    │ • User context  │    │ • TI lookup     │ │
│  │ • Parent-child  │    │ • Time context  │    │ • Risk calc     │ │
│  │ • Renamed check │    │ • Path context  │    │ • Decision      │ │
│  └─────────────────┘    └─────────────────┘    └─────────────────┘ │
│           │                      │                      │          │
│           └──────────────────────┴──────────────────────┘          │
│                                  │                                  │
│                                  ▼                                  │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │                    DECISION & ACTION LAYER                   │   │
│  ├─────────────────────────────────────────────────────────────┤   │
│  │  AUTO-CLOSE  │  TIER1 QUEUE  │  ESCALATE  │  CONTAIN        │   │
│  │   (risk<20)  │  (risk 20-69) │ (risk≥100) │ (risk≥150)      │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Playbook 1: Signature-Based Triage

**Purpose:** Fast initial triage based on known-bad patterns and process relationships.

**Trigger:** LOTL alert from SIEM (Splunk)

**Checks Performed:**
- Check 1: LOLBin Identification
- Check 2: High-Fidelity Signature Matching
- Check 3: Parent-Child Process Analysis
- Check 4: Binary Renamed Detection

### Flowchart

```mermaid
flowchart TD
    A[🚨 LOTL Alert Received<br/>from Splunk] --> B{Check 1:<br/>Is binary in<br/>LOLBin list?}
    
    B -->|No| B1[❌ EXIT<br/>Not a LOLBin<br/>Close alert]
    B -->|Yes| C{Check 2:<br/>HIGH-FIDELITY<br/>signature match?}
    
    C -->|Yes: certutil -urlcache| C1[🔴 sig_risk = 60<br/>MITRE: T1105]
    C -->|Yes: ntdsutil ifm| C2[🔴 sig_risk = 80<br/>MITRE: T1003.003]
    C -->|Yes: powershell -enc| C3[🟠 sig_risk = 45<br/>MITRE: T1059.001]
    C -->|Yes: mshta http| C4[🔴 sig_risk = 60<br/>MITRE: T1218.005]
    C -->|Yes: wmic /node| C5[🟠 sig_risk = 45<br/>MITRE: T1047]
    C -->|Yes: Other pattern| C6[🟡 sig_risk = 40-65<br/>See signature table]
    C -->|No match| C7[⚪ sig_risk = 0]
    
    C1 --> D{Check 3:<br/>Parent-Child<br/>Anomaly?}
    C2 --> D
    C3 --> D
    C4 --> D
    C5 --> D
    C6 --> D
    C7 --> D
    
    D -->|Office → Shell| D1[🔴 pc_risk = 50<br/>Malicious Macro]
    D -->|Browser → LOLBin| D2[🔴 pc_risk = 45<br/>Drive-by Download]
    D -->|WMI → Shell| D3[🔴 pc_risk = 45<br/>Lateral Movement]
    D -->|Svchost → Shell| D4[🟠 pc_risk = 40<br/>Service Abuse]
    D -->|Normal/Expected| D5[⚪ pc_risk = 0]
    
    D1 --> E{Check 4:<br/>Binary Renamed?<br/>Image ≠ OriginalFileName}
    D2 --> E
    D3 --> E
    D4 --> E
    D5 --> E
    
    E -->|Yes| E1[🔴 rename_risk = 50<br/>Masquerading Detected]
    E -->|No| E2[⚪ rename_risk = 0]
    
    E1 --> F[Calculate Playbook 1 Risk:<br/>pb1_risk = sig_risk + pc_risk + rename_risk]
    E2 --> F
    
    F --> G{Playbook 1<br/>Risk Assessment}
    
    G -->|pb1_risk ≥ 100| H1[🔴 CRITICAL PATH<br/>Flag for immediate review<br/>Continue to Playbook 2]
    G -->|pb1_risk 50-99| H2[🟠 HIGH PATH<br/>Continue to Playbook 2]
    G -->|pb1_risk 1-49| H3[🟡 MEDIUM PATH<br/>Continue to Playbook 2]
    G -->|pb1_risk = 0| H4[🟢 LOW PATH<br/>Continue to Playbook 2]
    
    H1 --> I[➡️ Pass to Playbook 2<br/>with pb1_risk and flags]
    H2 --> I
    H3 --> I
    H4 --> I
```

### Playbook 1 Decision Table

| Scenario | Sig Risk | PC Risk | Rename Risk | PB1 Total | Path |
|----------|----------|---------|-------------|-----------|------|
| certutil download + Office→PS | 60 | 50 | 0 | 110 | CRITICAL |
| ntdsutil ifm (no PC anomaly) | 80 | 0 | 0 | 80 | HIGH |
| Renamed PS + normal parent | 0 | 0 | 50 | 50 | HIGH |
| powershell -enc (normal) | 45 | 0 | 0 | 45 | MEDIUM |
| wmic normal query | 0 | 0 | 0 | 0 | LOW |

---

## Playbook 2: Contextual Enrichment

**Purpose:** Add host, user, time, and path context to refine risk assessment.

**Trigger:** Output from Playbook 1

**Checks Performed:**
- Check 5: Host Context
- Check 6: User Context
- Check 7: Time Context
- Check 8: Path Context
- Check 9: Command-Line Length

### Flowchart

```mermaid
flowchart TD
    A[📥 Receive from Playbook 1<br/>pb1_risk + alert data] --> B[Check 5:<br/>HOST CONTEXT<br/>Query Asset DB]
    
    B --> B1{Asset DB Result}
    B1 -->|Domain Controller| B2[🔴 host_crit = critical<br/>host_risk = 30<br/>modifier = 2.0]
    B1 -->|Server| B3[🟠 host_crit = high<br/>host_risk = 20<br/>modifier = 1.5]
    B1 -->|Workstation| B4[🟢 host_crit = standard<br/>host_risk = 0<br/>modifier = 1.0]
    B1 -->|Not Found| B5[⚠️ host_crit = unknown<br/>host_risk = 10<br/>FLAG: Asset gap]
    
    B2 --> C[Check 6:<br/>USER CONTEXT<br/>Query Identity DB]
    B3 --> C
    B4 --> C
    B5 --> C
    
    C --> C1{Identity DB Result}
    C1 -->|Domain Admin| C2[🔴 user_risk = 25<br/>privilege = domain_admin]
    C1 -->|Local Admin| C3[🟠 user_risk = 15<br/>privilege = local_admin]
    C1 -->|Service Account| C4{Running<br/>interactive<br/>process?}
    C1 -->|Standard User| C5[🟢 user_risk = 0<br/>privilege = standard]
    C1 -->|New Account <30d| C6[🟠 user_risk = 15<br/>FLAG: New account]
    C1 -->|Not Found| C7[⚠️ user_risk = 10<br/>FLAG: Unknown user]
    
    C4 -->|Yes: PS/CMD| C4a[🔴 svc_int_risk = 35<br/>FLAG: Service account<br/>running interactive!]
    C4 -->|No| C4b[🟢 svc_int_risk = 0]
    
    C2 --> D[Check 7:<br/>TIME CONTEXT<br/>Evaluate timestamp]
    C3 --> D
    C4a --> D
    C4b --> D
    C5 --> D
    C6 --> D
    C7 --> D
    
    D --> D1{Time Evaluation}
    D1 -->|Business Hours<br/>08:00-18:00 Sun-Thu| D2[🟢 time_risk = 0<br/>Normal hours]
    D1 -->|Off Hours<br/>Night/Weekend| D3[🟠 time_risk = 15<br/>Suspicious timing]
    D1 -->|Change Window<br/>Thu 22:00 - Fri 06:00| D4[🟢 time_risk = -10<br/>Expected maintenance]
    
    D2 --> E[Check 8:<br/>PATH CONTEXT<br/>Evaluate execution path]
    D3 --> E
    D4 --> E
    
    E --> E1{Path Evaluation}
    E1 -->|Temp/AppData/Downloads| E2[🟠 path_risk = 20<br/>Suspicious location]
    E1 -->|System32/Normal| E3[🟢 path_risk = 0<br/>Normal location]
    
    E2 --> F[Check 9:<br/>COMMAND-LINE LENGTH<br/>Evaluate obfuscation]
    E3 --> F
    
    F --> F1{Command Length}
    F1 -->|> 1000 chars| F2[🔴 cmd_risk = 25<br/>Likely encoded payload]
    F1 -->|> 500 chars| F3[🟠 cmd_risk = 15<br/>Suspicious length]
    F1 -->|> 200 chars| F4[🟡 cmd_risk = 5<br/>Worth noting]
    F1 -->|≤ 200 chars| F5[🟢 cmd_risk = 0<br/>Normal length]
    
    F2 --> G[Calculate Playbook 2 Risk:<br/>pb2_risk = host_risk + user_risk +<br/>svc_int_risk + new_acct_risk +<br/>time_risk + path_risk + cmd_risk]
    F3 --> G
    F4 --> G
    F5 --> G
    
    G --> H[Store host_modifier<br/>for final calculation]
    
    H --> I[➡️ Pass to Playbook 3<br/>pb1_risk + pb2_risk +<br/>host_modifier + all flags]
```

### Playbook 2 Enrichment Summary

| Check | Source | Risk Range | Key Flags |
|-------|--------|------------|-----------|
| Host Context | Asset DB / CMDB | +0 to +30, ×1.0-2.0 | Unknown asset |
| User Context | AD / Identity DB | +0 to +25 | Service interactive, New account |
| Time Context | Event timestamp | -10 to +15 | Change window |
| Path Context | Image path | +0 to +20 | - |
| Cmd Length | CommandLine field | +0 to +25 | - |

---

## Playbook 3: Statistical Analysis, TI, and Decision

**Purpose:** Final risk calculation with behavioral analysis, threat intelligence, and automated response.

**Trigger:** Output from Playbook 2

**Checks Performed:**
- Check 10: Statistical Baseline Deviation
- Check 11: Threat Intelligence Matching
- Check 12: Risk Aggregation and Decision

### Flowchart

```mermaid
flowchart TD
    A[📥 Receive from Playbook 2<br/>pb1_risk + pb2_risk +<br/>host_modifier + flags] --> B[Check 10:<br/>STATISTICAL BASELINE<br/>Query baseline DB]
    
    B --> B1{Baseline Lookup<br/>User + Binary}
    B1 -->|No baseline exists| B2[🟠 stats_risk = 25<br/>stats_anomaly = first_time<br/>Never seen for this user]
    B1 -->|Baseline found| B3{Calculate<br/>Z-Score}
    
    B3 -->|Z > 3| B4[🔴 stats_risk = 20<br/>stats_anomaly = high_deviation<br/>Significant anomaly]
    B3 -->|Z 2-3| B5[🟠 stats_risk = 10<br/>stats_anomaly = moderate<br/>Elevated activity]
    B3 -->|Z < 2| B6[🟢 stats_risk = 0<br/>stats_anomaly = normal<br/>Within baseline]
    
    B2 --> C[Check 11:<br/>THREAT INTELLIGENCE<br/>Extract & Match IOCs]
    B4 --> C
    B5 --> C
    B6 --> C
    
    C --> C1[Extract from CommandLine:<br/>• Domains via regex<br/>• IPs via regex<br/>• URLs via regex]
    
    C1 --> C2{TI Lookup<br/>Query threat_intel DB}
    
    C2 -->|Match: Critical + High Conf| C3[🔴 ti_risk = 70<br/>ti_escalate = TRUE<br/>Actor: threat_actor<br/>Malware: malware_family]
    C2 -->|Match: Critical + Med Conf| C4[🔴 ti_risk = 55<br/>Attribution available]
    C2 -->|Match: High severity| C5[🟠 ti_risk = 40<br/>Known bad IOC]
    C2 -->|Match: Medium/Low| C6[🟡 ti_risk = 25<br/>Suspicious IOC]
    C2 -->|No Match| C7[⚪ ti_risk = 0<br/>No TI correlation]
    
    C3 --> D[Check 12:<br/>RISK AGGREGATION]
    C4 --> D
    C5 --> D
    C6 --> D
    C7 --> D
    
    D --> D1[Calculate Total Risk:<br/><br/>subtotal = pb1_risk + pb2_risk +<br/>stats_risk + ti_risk<br/><br/>total_risk = subtotal × host_modifier]
    
    D1 --> E{DECISION ENGINE}
    
    E -->|ti_escalate = TRUE| F1[🔴 ACTION: ESCALATE_IR<br/>Reason: Critical TI Match<br/>SLA: Immediate]
    E -->|total_risk ≥ 150| F2[🔴 ACTION: CONTAIN + ESCALATE<br/>Auto-isolate host<br/>Disable user account<br/>SLA: Immediate]
    E -->|total_risk ≥ 100| F3[🔴 ACTION: ESCALATE_IR<br/>Create P1 incident<br/>Notify SOC lead<br/>SLA: 15 minutes]
    E -->|total_risk 70-99| F4[🟠 ACTION: TIER2_INVESTIGATE<br/>Assign senior analyst<br/>SLA: 1 hour]
    E -->|total_risk 40-69| F5[🟡 ACTION: TIER1_INVESTIGATE<br/>Standard investigation<br/>SLA: 4 hours]
    E -->|total_risk 20-39| F6[🔵 ACTION: TIER1_REVIEW<br/>Quick review queue<br/>SLA: 8 hours]
    E -->|total_risk < 20| F7[🟢 ACTION: AUTO_CLOSE<br/>Log for hunting<br/>Update baseline]
    
    F1 --> G[📋 Generate Case:<br/>• Risk breakdown<br/>• All flags<br/>• TI attribution<br/>• Recommended actions]
    F2 --> G
    F3 --> G
    F4 --> G
    F5 --> G
    F6 --> G
    
    F2 --> H[🔒 CONTAINMENT ACTIONS:<br/>1. Isolate host via EDR API<br/>2. Disable user via AD API<br/>3. Block IOCs at firewall<br/>4. Preserve evidence]
    
    F7 --> I[📝 AUTO-CLOSE:<br/>• Log decision rationale<br/>• Update baseline stats<br/>• Add to hunting backlog]
    
    G --> J[✅ END: Case Created]
    H --> J
    I --> K[✅ END: Alert Closed]
```

### Risk Aggregation Formula

```
┌─────────────────────────────────────────────────────────────────────┐
│                     RISK CALCULATION                                │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  PLAYBOOK 1 (Signature-Based):                                     │
│    pb1_risk = signature_risk + parent_child_risk + renamed_risk    │
│              (0-80)           (0-50)              (0-50)            │
│                                                                     │
│  PLAYBOOK 2 (Context):                                             │
│    pb2_risk = host_risk + user_risk + svc_int_risk + new_acct_risk │
│              (0-30)      (0-25)      (0-35)         (0-15)          │
│            + time_risk + path_risk + cmd_length_risk               │
│              (-10 to +15) (0-20)     (0-25)                         │
│                                                                     │
│  PLAYBOOK 3 (Analytics + TI):                                      │
│    pb3_risk = stats_risk + ti_risk                                 │
│              (0-25)       (0-70)                                    │
│                                                                     │
│  FINAL CALCULATION:                                                │
│    subtotal = pb1_risk + pb2_risk + pb3_risk                       │
│    total_risk = subtotal × host_modifier                           │
│                            (1.0 to 2.0)                            │
│                                                                     │
│  THEORETICAL MAXIMUM: ~400+ points                                 │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Complete Flow: All Three Playbooks

```mermaid
flowchart TD
    subgraph SIEM["SPLUNK (Detection)"]
        A1[Sysmon Event] --> A2[Basic Parsing]
        A2 --> A3[Pre-enrichment<br/>from lookups]
        A3 --> A4[Generate Alert]
    end
    
    subgraph PB1["PLAYBOOK 1: Signature Triage"]
        B1[Receive Alert] --> B2[LOLBin Check]
        B2 --> B3[Signature Match]
        B3 --> B4[Parent-Child Check]
        B4 --> B5[Renamed Check]
        B5 --> B6[pb1_risk calculated]
    end
    
    subgraph PB2["PLAYBOOK 2: Context Enrichment"]
        C1[Receive pb1_risk] --> C2[Host Context<br/>Asset DB API]
        C2 --> C3[User Context<br/>Identity DB API]
        C3 --> C4[Time Context]
        C4 --> C5[Path Context]
        C5 --> C6[Cmd Length]
        C6 --> C7[pb2_risk calculated]
    end
    
    subgraph PB3["PLAYBOOK 3: Risk + Response"]
        D1[Receive pb1 + pb2] --> D2[Statistical<br/>Baseline Check]
        D2 --> D3[Threat Intel<br/>IOC Lookup]
        D3 --> D4[Risk Aggregation]
        D4 --> D5{Decision}
    end
    
    subgraph ACTIONS["Response Actions"]
        E1[🟢 AUTO-CLOSE]
        E2[🔵 TIER1 REVIEW]
        E3[🟡 TIER1 INVESTIGATE]
        E4[🟠 TIER2 INVESTIGATE]
        E5[🔴 ESCALATE IR]
        E6[🔴 CONTAIN + ESCALATE]
    end
    
    A4 --> B1
    B6 --> C1
    C7 --> D1
    
    D5 -->|risk < 20| E1
    D5 -->|risk 20-39| E2
    D5 -->|risk 40-69| E3
    D5 -->|risk 70-99| E4
    D5 -->|risk ≥ 100| E5
    D5 -->|risk ≥ 150| E6
```

---

## Decision Matrix: Complete Scenarios

| Scenario | PB1 Risk | PB2 Risk | PB3 Risk | Modifier | Total | Action |
|----------|----------|----------|----------|----------|-------|--------|
| certutil download + TI match + standard WS | 60 | 0 | 70 | ×1.0 | 130 | ESCALATE |
| Word→PS encoded on DC at 3 AM | 95 | 75 | 25 | ×2.0 | 390 | CONTAIN |
| ntdsutil on DC by admin off-hours | 80 | 70 | 25 | ×2.0 | 350 | CONTAIN |
| Renamed PS on workstation | 50 | 0 | 25 | ×1.0 | 75 | TIER2 |
| wmic remote by standard user | 45 | 0 | 25 | ×1.0 | 70 | TIER2 |
| PS encoded by engineer (normal) | 45 | 0 | 0 | ×1.0 | 45 | TIER1 |
| Admin PS in change window | 0 | 15 | 0 | ×1.5 | 22 | REVIEW |
| Service account wmic (scheduled) | 0 | 0 | 0 | ×1.0 | 0 | CLOSE |

---

## SOAR Platform Implementation Notes

### Splunk SOAR (Phantom)

```python
# Playbook 1: Signature Triage
def signature_triage(container, artifact):
    # Extract fields
    binary_name = artifact.get('binary_name')
    command_line = artifact.get('CommandLine')
    parent_name = artifact.get('parent_name')
    original_filename = artifact.get('OriginalFileName')
    
    risk = 0
    flags = []
    
    # Check signatures
    if re.search(r'certutil.*-urlcache', command_line, re.I):
        risk += 60
        flags.append('certutil_download')
    
    if re.search(r'ntdsutil.*ifm', command_line, re.I):
        risk += 80
        flags.append('ntdsutil_ifm')
    
    # Check parent-child
    if parent_name.upper() in ['WINWORD.EXE', 'EXCEL.EXE'] and \
       binary_name.lower() in ['powershell.exe', 'cmd.exe']:
        risk += 50
        flags.append('office_macro')
    
    # Check renamed
    if binary_name != original_filename and original_filename:
        risk += 50
        flags.append('binary_renamed')
    
    return {'pb1_risk': risk, 'flags': flags}
```

### Palo Alto XSOAR

```yaml
# Playbook structure
tasks:
  - id: "1"
    name: "Extract Alert Fields"
    type: regular
    script: ExtractAlertFields
    
  - id: "2"
    name: "LOLBin Check"
    type: condition
    conditions:
      - label: "Is LOLBin"
        condition:
          - - left: inputs.binary_name
              operator: in
              right: ${LOLBin_List}
    
  - id: "3"
    name: "Signature Matching"
    type: regular
    script: MatchSignatures
    
  - id: "4"
    name: "Enrich Host Context"
    type: regular
    script: GetAssetInfo
    args:
      hostname: ${inputs.host}
```

### Microsoft Sentinel (Logic Apps)

```json
{
  "definition": {
    "triggers": {
      "When_alert_created": {
        "type": "Microsoft.SecurityInsights/alertRules"
      }
    },
    "actions": {
      "Get_host_info": {
        "type": "ApiConnection",
        "inputs": {
          "host": "@{triggerBody()?['host']}"
        }
      },
      "Calculate_risk": {
        "type": "Compose",
        "inputs": "@add(variables('sig_risk'), variables('context_risk'))"
      }
    }
  }
}
```

---

## Pros and Cons: SOAR vs SIEM-Native

### SOAR Approach

| Pros | Cons |
|------|------|
| ✅ Active containment (isolate, disable) | ❌ Additional latency (5-30 seconds) |
| ✅ External API enrichment | ❌ More integration points to maintain |
| ✅ Visual playbook editing | ❌ Additional licensing cost |
| ✅ Approval workflows | ❌ Harder to debug |
| ✅ Cross-SIEM compatibility | ❌ Statistical analysis is slow |
| ✅ Case management built-in | ❌ Data must traverse systems |

### SIEM-Native Approach

| Pros | Cons |
|------|------|
| ✅ Sub-second decisions | ❌ No active containment |
| ✅ All data local | ❌ Splunk-specific |
| ✅ Single platform | ❌ No approval workflows |
| ✅ Easy debugging | ❌ Limited external enrichment |
| ✅ Lower cost | ❌ No visual playbook |
| ✅ Statistical analysis native | ❌ Case management separate |

### Recommendation

```
┌─────────────────────────────────────────────────────────────────────┐
│                     RECOMMENDED APPROACH                            │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  START: SIEM-Native (This POC)                                     │
│  • Implement all 12 checks in Splunk                               │
│  • Validate detection accuracy                                      │
│  • Tune thresholds                                                  │
│  • Measure FP rate                                                  │
│                                                                     │
│  THEN: Add SOAR for Response                                       │
│  • Keep detection in Splunk                                        │
│  • Route HIGH/CRITICAL alerts to SOAR                              │
│  • Use SOAR for containment actions only                           │
│  • Add approval workflows for auto-containment                     │
│                                                                     │
│  ┌─────────────┐         ┌─────────────┐                           │
│  │   SPLUNK    │         │    SOAR     │                           │
│  │ Detection + │────────▶│  Response   │                           │
│  │   Triage    │  Only   │  Actions    │                           │
│  │             │  HIGH+  │             │                           │
│  └─────────────┘         └─────────────┘                           │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## What NOT to Do in SOAR

| Anti-Pattern | Why It's Bad | Alternative |
|--------------|--------------|-------------|
| Run statistical queries | Too slow, times out | Pre-compute in SIEM summary index |
| Query raw logs | Latency kills playbook | Include data in alert payload |
| Complex regex matching | Hard to maintain | Do pattern matching in SIEM |
| Call 10+ APIs sequentially | Playbook takes > 30s | Parallelize or pre-enrich |
| Auto-contain without thresholds | Breaks production | Require risk ≥150 + approval |
| Store baselines in SOAR | Wrong tool for analytics | Use SIEM or dedicated UEBA |

---

## Files Reference

This SOAR documentation is part of the LOTL Detection POC package:

| File | Purpose |
|------|---------|
| **SOAR_Playbooks.md** | This file - complete SOAR option |
| LOTL_Detection_Framework.md | All 12 checks reference |
| splunk_configuration.md | SIEM-native implementation |
| threat_intel_integration.md | TI details |

---

*Document Version: 1.0 | November 2025*
