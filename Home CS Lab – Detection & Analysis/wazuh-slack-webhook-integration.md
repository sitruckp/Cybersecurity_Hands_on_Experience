# Wazuh to Slack Webhook Integration

## Overview

This document records the setup of real-time alert forwarding from a self-hosted Wazuh manager to a Slack channel using the built-in Integrator module and a Slack incoming webhook.

The work was performed on a home-lab Wazuh deployment running in Docker on an older Lenovo ThinkPad E520 (Ubuntu Server 24.04). The goal was practical experience with detection-to-notification pipelines common in blue-team and SOC environments.

## Why This Matters

- Provides near-real-time visibility into higher-severity alerts without constant dashboard watching.
- Demonstrates a lightweight, open-source method of integrating a SIEM/XDR platform with a collaboration tool.
- Produces a portfolio-ready example of alert routing and basic operational hygiene (filtering by level, keeping the host configuration clean via Docker volumes).

## Environment

- **Wazuh**: Single-node Docker stack (`wazuh-docker/single-node`), version 4.14.x
- **Host**: Ubuntu Server 24.04 LTS
- **Config file edited**: `config/wazuh_cluster/wazuh_manager.conf` (mounted into the manager container)
- **Slack**: Incoming webhook targeting the private channel `#wazuh-alerts`

## Implementation Steps

1. Created a Slack app and enabled Incoming Webhooks.
2. Generated a webhook URL bound to the `#wazuh-alerts` channel.
3. Added an `<integration>` block to the Wazuh manager configuration.
4. Restarted the Docker stack so the change was applied.
5. Verified delivery by observing live alerts appear in Slack.

## Configuration Added

The following block was appended to `wazuh_manager.conf` (webhook URL redacted for the portfolio):

```xml
<ossec_config>
  <integration>
    <name>slack</name>
    <hook_url>https://hooks.slack.com/services/YOUR/WEBHOOK/URL</hook_url>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

- `<level>10</level>` forwards only alerts of severity 10 or higher, reducing noise.
- `<alert_format>json</alert_format>` is required for the Slack integration.

After editing, the stack was restarted with:

```bash
cd ~/wazuh-docker/single-node
docker compose down
docker compose up -d
```

## Verification

Alerts of level 10+ began appearing in the Slack channel immediately after the restart. Example events included Auditd promiscuous-mode detections (Rule 80710), which are expected in this lab because Suricata and Docker interfaces operate in promiscuous mode.

Sample Slack message content confirmed:
- Alert title and description
- Rule ID and level
- Agent name
- Relevant log excerpt

## Notes and Next Steps

- The webhook URL is treated as a secret and is not committed to version control.
- If alert volume becomes high, the level filter can be raised or additional filters (`<group>`, `<rule_id>`) can be added.
- This integration uses only outbound HTTPS and does not expose new services on the lab network.

## References

- Wazuh documentation: External API integration (Slack)
- Slack documentation: Incoming Webhooks
