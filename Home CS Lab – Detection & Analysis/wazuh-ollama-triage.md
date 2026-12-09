# Local AI Triage of Wazuh Alerts with Ollama

## Overview

This lab demonstrates a lightweight, fully local pipeline for AI-assisted security alert triage:

- **Wazuh** (running in Docker on a low-resource Ubuntu lab server) generates JSON alerts.
- Recent alerts are copied to a Windows machine with more RAM.
- A local **Ollama** model analyzes the alerts and returns short, actionable triage summaries.

All processing stays on the private lab network. No cloud AI services are used.

## Why This Architecture

| Component | Hardware | Role | Reason |
|-----------|----------|------|--------|
| labserver | Lenovo ThinkPad E520 (i5-2410M, 12 GB RAM) | Wazuh manager + indexer (Docker) | Keeps the SIEM responsive; limited RAM for large models |
| Windows AI host | GMKtec NUC (Ryzen 7 7730U, 16 GB RAM) | Ollama + triage | Dedicated capacity for local LLM inference |

Offloading the AI step prevents resource contention on the 12 GB lab server while still providing private, offline analysis suitable for portfolio documentation and blue-team practice.

## Prerequisites

- Wazuh single-node Docker stack running on labserver (`192.168.0.199`).
- SSH access to labserver on port 2222 (user `kevin`).
- Ollama installed on the Windows host with at least one model pulled (tested with `qwen3.5:4b`).
- PowerShell 5.1+ on Windows.

## Working Pipeline

### 1. Copy recent alerts from labserver

Connect and create a user-readable copy of the latest alerts:

```bash
ssh -p 2222 kevin@192.168.0.199
sudo tail -n 50 /var/lib/docker/volumes/single-node_wazuh_logs/_data/alerts/alerts.json > ~/wazuh-recent.json
exit
```

Pull the file to Windows:

```powershell
scp -P 2222 kevin@192.168.0.199:~/wazuh-recent.json $env:USERPROFILE\wazuh-recent.json
```

### 2. Send an alert to Ollama for triage

```powershell
$alert = Get-Content $env:USERPROFILE\wazuh-recent.json -Tail 1

$body = @{
  model  = "qwen3.5:4b"
  prompt = "You are a SOC analyst. In 2-3 sentences summarize this Wazuh alert. Note the rule level if present, what happened, and one recommended next action. Alert: $alert"
  stream = $false
} | ConvertTo-Json

(Invoke-WebRequest -Method POST -Uri http://localhost:11434/api/generate -Body $body -ContentType "application/json" -UseBasicParsing).Content |
  ConvertFrom-Json | Select-Object -ExpandProperty response
```

## Sample Result

**Input (Level 3 alert excerpt):**
```json
{"rule":{"level":3,"description":"PAM: Login session opened.","id":"5501",...},"agent":{"name":"labserver"},"data":{"dstuser":"kevin"},...}
```

**Ollama (qwen3.5:4b) output:**
> A Level 3 Wazuh rule detected a PAM login session opened by user `kevin` on agent `labserver`, consistent with the MITRE Valid Accounts technique. Since this event has fired twice, verify whether the user is authorized for local access and monitor for subsequent privilege escalation attempts.

A second run produced a similarly grounded summary focused on authentication success and recommended review of privileged access.

## Quality Assessment

- The model correctly identified the rule level, event type, user, and host.
- It referenced MITRE appropriately and suggested a reasonable next action.
- Output is concise and usable for lab/portfolio purposes.
- Low-severity (Level 3) alerts dominate quiet periods; higher-severity events will produce more interesting triage results.

## Resource & Safety Notes

- First model load can take 15–60 seconds; subsequent calls are faster.
- `qwen3.5:4b` (~3.3 GB) runs comfortably on 16 GB RAM.
- Ollama listens on localhost by default — do not expose port 11434 to the internet.
- Alerts may contain sensitive details; handle copied files carefully and delete them when finished.

## Next Improvements

- Filter for rule level ≥ 7 or ≥ 10 before sending to the model.
- Wrap the pull + filter + Ollama call into a reusable PowerShell function.
- Test with higher-severity alerts (failed logins, Suricata detections, etc.).
- Optionally try larger models (`qwen3.5:9b`) for deeper analysis when needed.

## Conclusion

The end-to-end local pipeline (Wazuh alerts → Windows → Ollama triage) is functional and produces usable analyst-style summaries. It provides practical experience with log handling, local AI, and blue-team triage while respecting the resource limits of the lab hardware.
