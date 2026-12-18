# Lab Network Audit and Hardening — 2026-12-18

**Date:** 18 December 2026  
**Scope:** labserver (192.168.0.199) and labserver2 (192.168.0.110)  
**Tools:** nmap, Lynis 3.1.7  
**Goal:** Establish a current security baseline for the lab hosts, identify configuration gaps, and apply practical hardening.

---

## 1. Network Discovery

**What:** Ping sweep and service enumeration of the lab subnet.  
**Why:** Confirm live hosts and exposed services before host-level auditing.  
**Cybersecurity tie-in:** Inventory is the first step of any assessment. You cannot secure what you have not identified.

```bash
sudo nmap -sn 192.168.0.0/24
sudo nmap -sV -O --top-ports 100 192.168.0.199 192.168.0.110 192.168.0.123
```

**Key findings:**
- labserver (192.168.0.199): Port 443 open (Wazuh dashboard).
- labserver2 (192.168.0.110): Port 22 open (OpenSSH 9.6p1 Ubuntu).
- labtarget (192.168.0.123): Port 22 open; other common ports closed.

---

## 2. Host Configuration Audit (Lynis)

**What:** Ran `sudo lynis audit system` on both Ubuntu hosts.  
**Why:** Lynis provides a scored, actionable review of configuration, permissions, and common misconfigurations without heavy resource use.  
**Cybersecurity tie-in:** Configuration baselines catch the misconfigurations that cause most real-world incidents.

### Initial Results

| Host       | Starting Hardening Index | Notes                          |
|------------|---------------------------|--------------------------------|
| labserver  | 80                        | Already well hardened          |
| labserver2 | 66                        | Older Lynis version; more gaps |

---

## 3. Hardening Actions Applied

### labserver (192.168.0.199)

- Set GRUB password (BOOT-5122) to protect boot options.
- Applied safe sysctl hardening values (KRNL-6000) via `/etc/sysctl.d/99-lab-hardening.conf`.

**Final index:** 84

### labserver2 (192.168.0.110)

- Set GRUB password (BOOT-5122).
- Applied the same safe sysctl values.
- Whitelisted Suricata’s promiscuous interface (`enp2s0`) in `/etc/lynis/custom.prf` (`if_promisc:enp2s0:Suricata IDS sensor`).
- Added legal banners to `/etc/issue` and `/etc/issue.net` (and enabled Banner in sshd_config).
- Configured password aging (PASS_MAX_DAYS 90, PASS_MIN_DAYS 1, PASS_WARN_AGE 7) and applied it to the kevin account with `chage`.
- Updated Lynis from the Ubuntu package (3.0.9) to the CISOfy community repository version (3.1.7).
- Corrected permissions on `/etc/sudoers.d` (directory set to 750).

**Final index:** 76

---

## 4. Vulnerability Scan Notes (nmap --script vuln)

**What:** Ran nmap vulnerability scripts against the hosts.  
**Observation:** The `vulners` script produced a long list of CVEs for OpenSSH 9.6p1.  
**Important:** These are version-based matches, not confirmed vulnerabilities. Ubuntu’s OpenSSH package includes security backports (verified via `apt changelog openssh-server`). The long list is mostly noise for a properly updated Ubuntu system.

A Slowloris finding on the Wazuh dashboard (port 443) was noted but is low practical risk in an isolated lab.

---

## 5. Final State

| Host       | Final Hardening Index | Critical Warnings | Key Controls Present                  |
|------------|-----------------------|-------------------|---------------------------------------|
| labserver  | 84                    | None              | Firewall, Fail2ban, Suricata, Wazuh, GRUB password |
| labserver2 | 76                    | None              | Firewall, Fail2ban, Suricata, Wazuh agent, GRUB password, banners, password aging |

Both hosts now have a clean Lynis baseline with no warnings. Remaining suggestions are optional (stricter SSH options, umask, separate partitions, etc.) and acceptable for a lab environment.

---

## 6. Lessons Learned

- Version-based vulnerability scanners (such as nmap’s vulners script) require correlation with the distribution’s package changelog before treating findings as real risk.
- Lynis is an effective, low-resource tool for establishing and tracking a host hardening baseline.
- Small, targeted changes (GRUB password, sysctl, banners, password aging) produce measurable improvements in the hardening index.
- Consistent tool versions across lab hosts make future comparisons easier.

---

## Next Actions

- Document this baseline for future comparison.
- Optionally apply the same GRUB password and sysctl changes to other lab hosts if desired.
- Continue using Lynis periodically (for example after major package updates) to track drift.

**Portfolio value:** Demonstrates practical host discovery, configuration auditing, interpretation of scanner noise, and incremental hardening on a multi-host lab. 