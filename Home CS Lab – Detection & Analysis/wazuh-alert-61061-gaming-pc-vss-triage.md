# Wazuh Alert Triage: Multiple Windows Application Error Events (Rule 61061) on Gaming_PC

**Date:** 2026-12-10  
**Agent:** Gaming_PC (ID 009)  
**Rule ID:** 61061 (Level 10)  
**Description:** Multiple Windows error application events  
**Source:** Slack notification from Wazuh integration

## Summary

Received a Slack alert for multiple Windows Application error events on the Gaming_PC agent. Investigation of the raw alert JSON showed the burst was caused by repeated Volume Shadow Copy Service (VSS) errors for an unregistered provider (SW_PROV, error 0x80040154). Classified as benign noise with no security impact. Documented for the portfolio; optional suppression rule prepared.

## What the Alert Means

- Wazuh rule 61061 triggers when multiple (typically 8+) Windows Application channel ERROR events occur within a short timeframe (≈240 seconds).
- It is the Application-log counterpart to rule 61110 (System log).
- Level 10 indicates a frequency-based correlation of lower-level application errors (parent rule 60602).
- Not an automatic high-severity security incident; the underlying events must be inspected.

## Investigation Steps

1. Located the alerts in the Wazuh Dashboard under **Threat intelligence → Threat Hunting**.
2. Filtered by `rule.id:61061` (time range covering the alert window).
3. Queried the raw alerts on the manager (labserver) inside the Wazuh Docker container:
   ```bash
   sudo docker exec single-node-wazuh.manager-1 grep -c "61061" /var/ossec/logs/alerts/alerts.json
   sudo docker exec single-node-wazuh.manager-1 grep -A 5 '"id":"61061"' /var/ossec/logs/alerts/alerts.json
   ```
4. Extracted the full alert JSON and the `previous_output` field containing the child events.

## Findings

- **Timestamp:** 2026-12-10T21:02:17+0000
- **Dominant events:** Provider **VSS** (Volume Shadow Copy Service)
- **Event IDs:** 22 and 12292
- **Message:** Volume Shadow Copy Service error: A critical component required by the Volume Shadow Copy service is not registered. The error returned from CoCreateInstance on class with CLSID `{3e02620c-e180-44f3-b154-2473646e4cb8}` and Name **SW_PROV** is `[0x80040154, Class not registered]`.
- This is a well-known Windows issue, frequently caused by incomplete install/uninstall of third-party backup software, leftover VSS providers, or certain Windows component problems.
- No indicators of compromise, unexpected application crashes outside VSS, authentication failures, or other security-relevant activity in the related events.

## Conclusion

**Classification:** Benign noise  
**Action taken:** Documented; no immediate remediation required for security purposes.  
**Optional remediation (if System Restore / Windows backups matter on the Gaming_PC):** Re-register VSS components or remove any leftover third-party backup software that left the SW_PROV registration.  
**Optional Wazuh tuning:** Create a local rule to suppress these specific VSS Event IDs so future bursts do not generate level-5/10 alerts.

### Example suppression rule (local_rules.xml)

```xml
<group name="windows,windows_application,">
  <rule id="100101" level="0">
    <if_sid>60602</if_sid>
    <field name="win.system.providerName">^VSS$</field>
    <field name="win.system.eventID">^22$|^12292$</field>
    <description>Ignore common unregistered VSS provider noise (SW_PROV / 0x80040154)</description>
  </rule>
</group>
```

After adding the rule, restart the manager:
```bash
sudo docker restart single-node-wazuh.manager-1
```

## Lessons Learned

- Application-log frequency rules (61061) and System-log frequency rules (61110) often surface the same class of Windows noise.
- Always inspect the child events (`previous_output` or dashboard expansion) — the rule description alone is insufficient.
- Common Windows service errors (VSS, DCOM, etc.) can generate high-volume level-10 alerts without representing a security incident.
- Documenting these noise patterns and preparing targeted ignore rules reduces alert fatigue and demonstrates practical blue-team triage.
- Raw alert access via Docker / `alerts.json` remains the most reliable method when dashboard filters or time ranges obscure results.

## References

- Wazuh rule 61061: Multiple Windows error application events (frequency on rule 60602)
- Windows VSS Event IDs 22 / 12292 – Class not registered (0x80040154) for SW_PROV
- Lab portfolio repository: https://github.com/sitruckp/Cybersecurity_Hands_on_Experience
