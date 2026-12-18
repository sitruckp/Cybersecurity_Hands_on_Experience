# Labtarget Build & Labserver Cleanup – 2026-12-17

## Overview
Converted a spare ThinkPad 11e into a dedicated intentionally vulnerable target (`labtarget`) and cleaned the same targets off the primary detection host (`labserver`). This improves separation between sensors and targets.

## labtarget (ThinkPad 11e)
- **Hardware**: Lenovo ThinkPad 11e (20DAS00100 / MT 20DA), Intel Celeron N2920 (4 cores), ~4 GB RAM (3.7 GiB usable), ~128 GB SSD
- **Hostname**: `labtarget`
- **IP**: 192.168.0.123
- **OS**: Ubuntu Server 24.04.5 LTS (minimal install)
- **User**: kevin
- **Lid-close**: Configured to ignore lid events so the laptop can run headless under the desk
- **Wazuh agent**: 4.14.9 installed and enrolled with manager at 192.168.0.199 (agent name: Labtarget)

### Intentionally Vulnerable Targets (Docker)
All targets are restricted by UFW to the lab LAN (192.168.0.0/24) only. Only one container is run at a time due to limited RAM.

| Service          | Port | Image                     | Notes                                      |
|------------------|------|---------------------------|--------------------------------------------|
| DVWA             | 8080 | vulnerables/web-dvwa      | Classic OWASP Top 10 practice              |
| OWASP Juice Shop | 3000 | bkimminich/juice-shop     | Modern web vulnerabilities                 |
| Cowrie           | 2222 | cowrie/cowrie             | SSH honeypot (named volume for logs)       |

**Compose locations**: `~/targets/dvwa`, `~/targets/juiceshop`, `~/targets/cowrie`

**UFW rules** (labtarget):
- OpenSSH allowed
- 8080, 3000, 2222 allowed from 192.168.0.0/24 only

## labserver Cleanup
Removed the same intentional targets that had previously been running on the primary detection host.

**Removed containers**:
- `dvwa` (vulnerables/web-dvwa)
- `juice-shop` (bkimminich/juice-shop)

**Removed images**:
- vulnerables/web-dvwa
- bkimminich/juice-shop

**Removed UFW rules** for ports 3000, 8080, and 8082.

**Cowrie**: No running container or image remained; only the leftover volume `cowrie-data` was removed.

**Remaining containers on labserver** (intentional):
- Wazuh stack (manager, indexer, dashboard)
- syslog-ng
- tor-proxy

## Architecture After Changes
| Machine     | IP              | Role                          |
|-------------|-----------------|-------------------------------|
| labserver   | 192.168.0.199   | Primary detection (Wazuh + Suricata) |
| labtarget   | 192.168.0.123   | Dedicated vulnerable targets (Docker) |
| labserver2  | 192.168.0.110   | Secondary Suricata sensor     |

## Notes
- labtarget is resource-constrained (~4 GB RAM). Run only one vulnerable container at a time.
- All services remain isolated to the lab LAN; no public exposure.
- Cleaner separation makes detection alerts easier to interpret and document.
