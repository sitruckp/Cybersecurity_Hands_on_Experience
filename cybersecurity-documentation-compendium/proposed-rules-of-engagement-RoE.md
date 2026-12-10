# Proposed Rules of Engagement (RoE) – Initial Cybersecurity Testing

**Public Portfolio Edition**  
**Date:** 2026  
**Classification:** Public – Educational / Portfolio Use

## Purpose

This document proposes a simple Rules of Engagement (RoE) for initial authorized testing in a higher-education environment. It is based on standard practices such as NIST SP 800-115 and tailored as an internal template. This aligns with NIST Cybersecurity Framework (CSF) Govern and Protect functions.

## Objectives

- Identify vulnerabilities (e.g., known CVEs) in limited areas to support compliance and risk reduction goals.
- Demonstrate risks safely without disrupting students, staff, or operations.
- Provide practical recommendations to improve security.

## Involved Team

- **Tester:** Designated authorized personnel
- **Oversight:** Server Operations leadership and designated lead
- **Emergency Contact:** IT On-Call

## Scope

**Allowed Areas:**
- External perimeter (public web servers or approved test URLs/IPs)
- Small internal test segment (non-production subnet via approved access)

**Not Allowed:**
- Student data systems
- Wireless or production systems during business hours
- Anything not explicitly listed

**Access:**
- Approved remote access or jump host (internal testing)
- Internet (external testing)

## Methodology and Tools

**Steps:**
1. OSINT – Passive Reconnaissance
2. Scanning (Nmap, OpenVAS or equivalent)
3. Basic Demo / Proof-of-Concept (approved only – no real harm)

**Tools:**
- Kali Linux with Nmap, OpenVAS, Wireshark, Metasploit auxiliaries (no full exploits)

**No-Go Actions:**
- No Denial-of-Service (DoS)
- No changing or deleting data
- Stop immediately if anything seems off

## Timeline

- **Testing Window:** Defined and approved in advance
- **Hours:** Business hours or approved off-hours
- **Check-Ins:** Regular status updates
- **Report:** Share findings within an agreed timeframe

## Safety Rules

- Pause immediately if any disruption occurs and notify oversight.
- Keep data secure: Anonymize reports, delete test logs after approval.
- Full transparency and ethical conduct.

## Reporting

Short format: Executive summary, findings list (risk + fix), positives.

## Approval

Formal approval by Server Operations leadership and appropriate stakeholders required before any testing begins.

---

*Disclaimer: Generalized public portfolio version for educational use. Not an official institutional document.*
