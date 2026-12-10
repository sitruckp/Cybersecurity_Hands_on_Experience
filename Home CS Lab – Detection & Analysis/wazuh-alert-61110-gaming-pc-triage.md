# Wazuh Alert Triage: Multiple System Error Events (Rule 61110) on Gaming_PC

**Date:** 2026-12-10  
**Agent:** Gaming_PC (ID 009)  
**Rule ID:** 61110 (Level 10)  
**Description:** Multiple System error events  
**Source:** Slack notification from Wazuh integration

## Summary

Received a Slack alert for multiple Windows System error events on the Gaming_PC agent. Investigation showed the alert was caused by a burst of common DistributedCOM Event ID 10010 timeouts. Classified as benign noise with no security impact. Documented for portfolio and optional suppression rule prepared.

## What the Alert Means

- Wazuh rule 61110 triggers when multiple (typically 8+) Windows System channel ERROR events occur within a short timeframe (≈240 seconds).
- Level 10 indicates a frequency-based correlation of lower-level system errors (parent rule 61102).
- Not an automatic high-severity security incident; requires inspection of the underlying events.

## Investigation Steps

1. Located the alert in the Wazuh Dashboard under **Threat intelligence → Threat Hunting**.
2. Filtered by agent name `Gaming_PC` and rule ID `61110`.
3. Queried the raw alerts on the manager (labserver) inside the Wazuh Docker container:
   ```bash
   sudo docker exec single-node-wazuh.manager-1 grep -c "61110" /var/ossec/logs/alerts/alerts.json
   sudo docker exec single-node-wazuh.manager-1 grep -A 5 '"id":"61110"' /var/ossec/logs/alerts/alerts.json
   ```
4. Extracted the full alert JSON and the `previous_output` field containing the child events.

## Findings

- **Timestamp:** 2026-12-10T05:39:14+0000 (12:39 AM local)
- **Dominant events:** Microsoft-Windows-DistributedCOM, Event ID **10010**
- **Message:** “The server {AB8902B4-09CA-4BB6-B78D-A8F59079A8D5} did not register with DCOM within the required timeout.”
- Secondary related event: Event ID 10029 involving `Windows.Media.Capture.Internal.AppCaptureShell` / `BcastDVRUserService` (Xbox Game Bar / broadcasting component).
- Pattern is a well-known Windows DCOM timeout that frequently appears on gaming systems, after sleep/wake, or when shell/media components are slow to register.
- No indicators of compromise, unexpected services, disk failures, or authentication issues in the related events.

## Conclusion

**Classification:** Benign noise  
**Action taken:** Documented; no immediate remediation required on the endpoint.  
**Optional hardening:** Create a local Wazuh rule to suppress Event ID 10010 from Microsoft-Windows-DistributedCOM so future bursts do not generate level-5/10 alerts.

### Example suppression rule (local_rules.xml)

```xml
<group name="windows,windows_system,">
  <rule id="100100" level="0">
    <if_sid>61102</if_sid>
    <field name="win.system.eventID">^10010$</field>
    <field name="win.system.providerName">^Microsoft-Windows-DistributedCOM$</field>
    <description>Ignore common DCOM 10010 timeout noise</description>
  </rule>
</group>
```

After adding the rule, restart the manager:
```bash
sudo docker restart single-node-wazuh.manager-1
```

## Lessons Learned

- Frequency rules (level 10) often surface system instability or known Windows quirks rather than pure security events.
- Always inspect the child/related events (`previous_output` or dashboard expansion) before escalating.
- Documenting noise alerts and creating targeted ignore rules is valuable blue-team practice for reducing alert fatigue.
- Raw alert access via Docker volume / `alerts.json` is reliable when the dashboard time range or filters hide events.

## References

- Wazuh rule 61110: Multiple System error events (frequency on rule 61102)
- Windows Event ID 10010 – DistributedCOM timeout (common non-security issue)
- Lab portfolio repository: https://github.com/sitruckp/Cybersecurity_Hands_on_Experience
