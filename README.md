# Enterprise SOC Lab & SIEM Threat Detection

## Overview
A virtualized Security Operations Center (SOC) lab built to ingest endpoint telemetry, simulate real-world attack techniques, and engineer custom SIEM detection rules mapped to the **MITRE ATT&CK** framework.

## Lab Architecture & Tools
* **SIEM Platform:** Splunk Enterprise
* **Telemetry & Logging:** Sysmon, Windows Event Logs, Linux Auth Logs
* **Endpoints:** Ubuntu Linux Server & Windows 10 VM (VirtualBox)
* **Framework:** MITRE ATT&CK

## Detection Use Cases Implemented
1. **Brute-Force Authentication Detection (MITRE T1110)**
   * **Trigger:** More than 5 failed login attempts within 2 minutes from a single source IP.
   * **Splunk SPL Query:**
     ```spl
     index=security EventCode=4625 OR "Failed password"
     | stats count by src_ip, user
     | where count > 5
     ```
2. **Suspicious PowerShell Execution (MITRE T1059.001)**
   * **Trigger:** Encoded PowerShell commands (`-enc` / `-EncodedCommand`) detected via Sysmon Event ID 1.
   * **Splunk SPL Query:**
     ```spl
     index=sysmon EventCode=1 Image="*\\powershell.exe" CommandLine="*-enc*"
     | table _time, ComputerName, User, CommandLine, ParentImage
     ```

## Incident Response Workflow
1. **Alert Triage:** Validate true positive vs. false positive using source IP reputation and process lineage.
2. **Containment:** Isolate affected host interface and block malicious IP at firewall level.
3. **Remediation & Reporting:** Reset compromised credentials and document root cause analysis.
