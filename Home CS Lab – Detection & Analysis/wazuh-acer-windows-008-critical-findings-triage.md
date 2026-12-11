# Wazuh Vulnerability Detection: Acer-Windows (Agent 008) Critical Findings Triage

**Date:** 2026-12-11  
**Agent:** Acer-Windows (008)  
**OS:** Microsoft Windows 11 Home 10.0.26300  
**Severity:** 13 Critical (reduced to 0 after remediation)  
**Primary packages:** Microsoft .NET 6.0, Visual Studio Code, VLC

## Overview

Wazuh Vulnerability Detector flagged 13 Critical-severity findings on the Acer-Windows agent. The bulk of the findings were tied to outdated .NET 6.0 components (CVE-2023-36049 and CVE-2024-0057) plus a smaller number of Visual Studio Code and VLC issues. After targeted package updates and removal of the end-of-support .NET 6.0 SDK, the Critical count dropped to zero.

## What

Wazuh’s Vulnerability Detector module correlates Syscollector inventory data against known CVEs. On Acer-Windows it reported:

- **CVE-2023-36049** (4 instances) – .NET 6.0 related
- **CVE-2024-0057** (4 instances) – .NET 6.0 related
- Additional Critical findings in Microsoft Visual Studio Code and VLC (resolved earlier via normal updates)

.NET 6 reached end of support in November 2024, so no further security patches are available for the 6.0 branch.

## Why

Leaving end-of-support runtimes in place creates persistent, high-severity findings that consume analyst time and mask newer issues. Removing or upgrading them is a standard blue-team hygiene task and demonstrates the ability to move from detection to validated remediation.

## Cybersecurity tie-in

- Vulnerability management is a core control in most frameworks (NIST, CIS, PCI-DSS).
- End-of-support software is a frequent finding in real environments; documenting the exact versions, the decision to remove versus upgrade, and the verification steps shows practical remediation skill.
- The exercise also highlights the difference between inventory-based vulnerability findings (persistent until the next scan) and event-based alerts.

## Triage Steps

1. Reviewed the Vulnerability Detection dashboard filtered to `agent.id: 008` and `vulnerability.severity: Critical`.
2. Identified the dominant packages: Microsoft .NET Host 6.0, .NET Host FX Runtime, .NET Runtime, and Windows Desktop components.
3. On the endpoint (elevated PowerShell) collected the current inventory:
   ```powershell
   dotnet --list-runtimes
   dotnet --list-sdks
   winget list --name ".NET"
   ```
4. Confirmed the presence of Microsoft .NET SDK 6.0.408 (EOL) alongside a supported Microsoft Windows Desktop Runtime 8.0.8.
5. Removed the unsupported SDK:
   ```powershell
   winget uninstall --id Microsoft.DotNet.SDK.6
   ```
6. Attempted removal of leftover Microsoft.DotNet.Native.Runtime 2.2.28604.0 packages (winget reported success but some ghost entries remained; these were non-critical).
7. Rebooted the endpoint and waited for the next Syscollector + vulnerability scan cycle.

## Findings

- The 6.0 SDK was the primary source of the Critical CVEs.
- The supported .NET 8 runtime remained installed and functional.
- After the next scan cycle the Critical count on agent 008 dropped from 13 → 8 → 0.
- Ghost 2.2 Native Runtime entries in `winget list` did not reintroduce the Critical findings.

## Remediation Summary

| Action | Result |
|--------|--------|
| Uninstall .NET SDK 6.0.408 | Critical CVEs cleared |
| Retain .NET 8 Desktop Runtime 8.0.8 | Supported runtime preserved |
| Reboot + wait for Wazuh scan | Dashboard confirmed zero Critical |

## Lessons Learned

- End-of-support runtimes (.NET 6) generate persistent Critical findings until removed.
- `winget` can leave ghost entries for older Native Runtime packages; verify with the Wazuh dashboard rather than relying solely on the package list.
- Always confirm a supported runtime remains before declaring the remediation complete.
- Vulnerability Detector findings are inventory-driven; a reboot plus the next scan cycle is required before the dashboard updates.

## Verification

- Critical severity count for Acer-Windows (008) = 0
- `dotnet --list-runtimes` still shows Microsoft.NETCore.App 8.0.x and Microsoft.WindowsDesktop.App 8.0.x
- No new application breakage reported after the SDK removal

---

**Lab portfolio note:** This write-up demonstrates end-to-end vulnerability triage, package-level remediation on a Windows endpoint, and validation through Wazuh’s Vulnerability Detector. Suitable for inclusion in the Cybersecurity Hands-on Experience repository.
