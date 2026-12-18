# Multi-Source Log Correlation: Exam Session Activity Reconstruction

**Type:** Log Analysis / Timeline Reconstruction  
**Date of Activity:** December 16, 2026  
**Scope:** Correlation of application event logs and wireless infrastructure records for two exam attempts during the same session window.  
**Objective:** Document observed network and application activity, reconstruct a timeline, and identify what the available evidence does and does not support.

## 1. Background and Scope

During an in-person exam session, an instructor observed behavior that prompted review of platform event logs. Specifically, one examinee left the testing room for an extended period while answer-saving activity continued on their account. A second examinee (noted as a close associate of the first) showed an unusual change in activity pace that coincided with an IP address change.

The investigation was limited to the following data sources:
- Platform quiz event logs (with IP addresses enabled) for both examinees
- Wireless access-point association records for one of the examinees’ devices

No disk images, memory captures, browser artifacts, or formal chain-of-custody procedures were involved. The goal was to determine what the available logs showed regarding session activity and network connections.

## 2. Data Sources

| Source | Description | Coverage |
|--------|-------------|----------|
| Platform Event Log – Examinee A | Timestamped quiz events, page navigation, answer saves, re-entries, and source IP | Full exam window (approx. 10:05–10:51) |
| Platform Event Log – Examinee B | Timestamped quiz events, answer saves, and source IP | Full exam window (approx. 10:07–10:47) |
| Wireless AP Associations | Device-to-access-point associations for Examinee A’s registered device | Same time window |

IP addresses observed:
- IP-1 (used by Examinee A early and late in the attempt)
- IP-Wireless-A (used by Examinee A during a mid-exam re-entry; also used early in Examinee B’s attempt)
- IP-Wireless-B (used by Examinee B after an IP change)

## 3. Timeline Reconstruction

### Examinee A
| Time | Platform Event | Source IP | Wireless AP Association (Examinee A device) | Notes |
|------|----------------|-----------|---------------------------------------------|-------|
| 10:05 | Quiz Entry; page navigation | IP-1 | — | Start of attempt |
| 10:05–10:21 | Page navigation; saves on early questions | IP-1 | — | Activity consistent with classroom presence |
| ~10:21 | Last classroom activity | IP-1 | — | — |
| 10:22 | — | — | AP-IDF | Device leaves exam-room area |
| 10:23–10:31 | — | — | AP-Area1 / AP-Area2 | Device associated outside exam room |
| 10:30 | Quiz Re-entry | IP-Wireless-A | (still outside) | New session from different IP |
| 10:30–10:46 | Heavy answer-saving activity across multiple questions | IP-Wireless-A | — | Sustained activity from second IP |
| 10:47 | — | — | AP-ExamRoom | Device returns to exam-room AP |
| 10:48 | Quiz Re-entry | IP-1 | AP-ExamRoom area | Return to original IP |
| 10:48–10:51 | Final question activity; submission | IP-1 | — | Completion |

### Examinee B
| Time | Platform Event | Source IP | Notes |
|------|----------------|-----------|-------|
| 10:07 | Quiz Entry | IP-Wireless-A | Single continuous attempt (no re-entry events) |
| 10:07–10:27 | Extended activity concentrated on early questions | IP-Wireless-A | — |
| 10:27 | IP change (mid-minute, no re-entry) | IP-Wireless-B | Activity pace increases |
| 10:27–10:47 | Saves across remaining questions; submission | IP-Wireless-B | — |

## 4. Key Observations

- Examinee A’s attempt shows two explicit re-entry events and activity from two different IP addresses within a single quiz attempt.
- The mid-exam activity on Examinee A’s account (10:30–10:46) originated from IP-Wireless-A. During this window, Examinee A’s registered device was associating with access points outside the exam room.
- Examinee A’s device re-associated with the exam-room access point at 10:47, one minute before the second re-entry and final submission from IP-1.
- Examinee B’s attempt used IP-Wireless-A from start until 10:27, then switched to IP-Wireless-B. There was no re-entry event; the change occurred within a continuous session.
- IP-Wireless-A appears in both examinees’ logs during overlapping portions of the exam window.
- Platform logs for this exam session contained no indicators that a lockdown browser mechanism was active.

## 5. Limitations of the Evidence

The available records support the following statements and do not support others:

**Supported by the data:**
- Multiple network addresses were used within Examinee A’s single exam attempt, accompanied by re-entry events.
- Examinee A’s registered device moved between access points during the period of activity from the second IP.
- An IP address change occurred on Examinee B’s attempt around the same general timeframe.

**Not supported by the data:**
- Definitive identification of the physical device that generated each save (LMS logs do not record MAC addresses, browser fingerprints, or hardware identifiers).
- Proof of who performed the keystrokes.
- Determination of whether activity resulted from a second device under the same account, an unattended session, or another mechanism.
- Any conclusion regarding academic integrity or intent.

IP address alone is not a reliable device identifier on a shared campus network. The same address can be reassigned, and a single device can receive different addresses across sessions.

## 6. Lessons Learned / Detection Patterns

While this case involved an academic testing environment, the technical patterns are relevant to enterprise log analysis:

- **Re-entry + IP change within a single session** is a useful indicator worth correlating with other data sources. In enterprise environments this can surface in VPN logs, application access logs, or identity provider logs.
- **Infrastructure correlation** (wireless controller, DHCP, or switch logs) significantly strengthens or weakens hypotheses that application logs alone cannot resolve.
- **Shared IP addresses across accounts** during the same time window warrant closer review when combined with other anomalies (pace changes, unusual session behavior, etc.).
- Application logs that lack device-level identifiers limit attribution. Analysts should document this limitation explicitly rather than over-interpret the data.
- Neutral, evidence-bound documentation is more useful than speculative conclusions when the available sources are incomplete.

## 7. Conclusion

The platform event logs and wireless association records show coordinated timing between network address changes, re-entry events, and physical device movement for one examinee, along with an IP change on a second examinee’s continuous attempt. These observations are documented above. The evidence does not establish the mechanism that produced the activity or support any determination beyond what the logs themselves record.

Further network-level data (DHCP/MAC bindings, wireless session logs for the second examinee) would be required to strengthen or refute device-level correlations.