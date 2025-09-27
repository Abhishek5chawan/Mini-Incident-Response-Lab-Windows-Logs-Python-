# Incident Report — Brute Force Detection (Demo)

**Date:** 2025-09-20
**Summary:** Detected multiple failed logon attempts from external source 203.0.113.45 against a Windows host. Python analysis flagged the IP for >3 failed attempts within 10 seconds.

## What happened
A remote IP (203.0.113.45) performed repeated failed login attempts targeting the 'guest' account, indicating a credential stuffing or brute-force attempt.

## Indicators of Compromise (IoCs)
- Source IP: 203.0.113.45
- EventID: 4625 (failed logon)
- Suspicious processes: cmd.exe spawned by powershell.exe (Sysmon EventID 1)

## How it was detected
- Windows Event logs exported and analyzed with a short Python script (`analysis/detect_bruteforce.py`).
- Splunk saved searches (in the other project) also flagged similar activity in the logset.

## Recommended remediation
- Block source IP at perimeter firewall and review related logs.
- Enforce account lockout policies and reset impacted credentials.
- Investigate host for post-compromise activity and scan for persistence.

---
Prepared by: Demo Sec Analyst
