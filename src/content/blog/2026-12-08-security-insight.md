---
title: "Detecting Kerberoasting: Event ID 4769, Encryption Types, and Detection Engineering"
description: "A practical guide to detecting Kerberoasting in Active Directory using Kerberos service ticket telemetry, encryption downgrades, and SIEM detection logic."
date: "2026-12-08"
tags: ["Cybersecurity", "Security Operations"]
category: "Cyber Security"
difficulty: "Intermediate"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-08-detecting-kerberoasting-event-id-4769-encryption-types-and-detection-engineering.svg"
---

Kerberoasting remains one of the most reliable post-exploitation techniques in Active Directory (AD) environments. Because it abuses legitimate Kerberos protocol behavior, traditional security controls rarely block it outright. Any domain account, regardless of privilege level, can request a Kerberos Ticket Granting Service (TGS) ticket for any service registered with a Service Principal Name (SPN).

Once an attacker requests that ticket, the Key Distribution Center (KDC) generates a ticket encrypted with the password hash of the target service account. The attacker extracts this ticket from memory or captures the response and attempts to crack the password hash offline without generating any additional network traffic to the domain controller.

For security operations teams, detecting Kerberoasting requires understanding how Kerberos ticket requests manifest in event logs, identifying structural anomalies in those requests, and separating normal application authentication from automated harvesting.

---

## How Kerberoasting Manifests in Telemetry

When a user account requests access to a service, the client sends a `KRB_TGS_REQ` message to the KDC on the Domain Controller. The KDC processes the request and returns a `KRB_TGS_REP` message containing the ticket.

On Windows Domain Controllers with Audit Kerberos Service Ticket Operations enabled, this action generates **Event ID 4769** (*A Kerberos service ticket was requested*) in the Security event log.

A standard Event ID 4769 log contains key fields essential for detection engineering:

```text
Log Name:      Security
Source:        Microsoft-Windows-Security-Auditing
Event ID:      4769
Task Category: Kerberos Service Ticket Operations
Level:         Information

Account Information:
    Account Name:        j.doe@corp.internal
    Account Domain:      CORP

Service Information:
    Service Name:        svc_sql_prod
    Service ID:          S-1-5-21-3456789012-3456789012-3456789012-5001

Network Information:
    Client Address:      ::ffff:192.168.10.45
    Client Port:         51234

Additional Information:
    Ticket Options:      0x40810000
    Ticket Encryption:   0x17
    Failure Code:        0x0
```

### Key Telemetry Attributes

To build high-fidelity detections, you need to understand four primary fields within Event ID 4769:

1. **Service Name**: Identifies the target account. Machine accounts end with a `$` (e.g., `WORKSTATION01$`), while user-based service accounts typically use explicit names (e.g., `svc_sql_prod`). Kerberoasting specifically targets user-based service accounts because machine account passwords are 120-character random strings that cannot be practical cracked offline.
2. **Ticket Encryption Type (`0x17`)**: Indicates the algorithm used to encrypt the ticket. 
   - `0x17` represents **RC4-HMAC**.
   - `0x12` represents **AES256-CTS-HMAC-SHA1-96**.
   - `0x11` represents **AES128-CTS-HMAC-SHA1-96**.
   Attackers often explicitly request RC4 (`0x17`) even if the environment supports AES, because RC4 hashes are significantly faster to crack using tools like Hashcat (mode 13100 vs mode 19700).
3. **Ticket Options**: A bitmask representing Kerberos request flags. Offensive tools like Rubeus or Impacket often use specific default ticket options (e.g., `0x40810000` or `0x40800000`) that may differ from standard Windows client behavior.
4. **Failure Code**: `0x0` indicates a successful ticket issuance. Non-zero codes (like `0x1B` for expired tickets or `0x6` for unknown SPNs) represent failures and can usually be filtered out of basic Kerberoasting detection rules.

---

## Designing Detection Logic

A naive rule that alerts on every Event ID 4769 with encryption type `0x17` will flood a SOC with false positives. Legacy applications, older network shares, and unconfigured service accounts frequently request RC4 tickets natively.

Effective detection requires a combination of **filtering**, **encryption downgrade identification**, and **threshold-based aggregation**.

### Strategy 1: High-Volume TGS Request Aggregation

Offensive tools like `GetUserSPNs.py` or `Rubeus kerberoast` typically query AD for all user accounts with SPNs and immediately request TGS tickets for all of them in rapid succession.

A reliable baseline query groups Event ID 4769 logs by the requesting user within a short timeframe and counts distinct target service names.

#### KQL Query (Sentinel / Defender XDR)

```kql
SecurityEvent
| where EventID == 4769
| where Status == "0x0"
// Filter out computer accounts acting as target services
| where not(TargetUserName endswith "$")
// Filter out computer accounts acting as requesting users
| where not(AccountName endswith "$")
// Exclude KRBTGT service requests (standard logon activity)
| where TargetUserName !startswith "krbtgt"
| summarize 
    DistinctServices = dcount(TargetUserName),
    ServiceList = make_set(TargetUserName),
    StartTime = min(TimeGenerated),
    EndTime = max(TimeGenerated)
    by AccountName, IpAddress, TicketEncryptionType
| where DistinctServices > 5
| extend DurationSeconds = datetime_diff('second', EndTime, StartTime)
| where DurationSeconds < 60
```

This query looks for a single user requesting tickets for more than 5 distinct non-computer service accounts within a 60-second window. Adjust the `DistinctServices` threshold based on the size of your environment.

### Strategy 2: RC4 Encryption Downgrade Detection

If your environment has broadly deployed AES support across Active Directory, any explicit request for RC4 (`0x17`) warrants inspection, particularly if the requesting system or account supports AES.

Attackers using custom toolings or specific flags (e.g., `Rubeus.exe kerberoast /rc4`) deliberately force the KDC to issue RC4-encrypted tickets.

#### LogRhythm / Splunk SPL Example

```spl
index=winlog_security EventCode=4769 Status="0x0" 
NOT (TargetUserName="*$") 
NOT (AccountName="*$") 
NOT (TargetUserName="krbtgt")
TicketEncryptionType="0x17"
| stats count dcount(TargetUserName) as unique_services values(TargetUserName) as services by AccountName, ClientAddress
| where unique_services >= 3
```

---

## Investigation Workflow

When a Kerberoasting alert triggers, follow a structured triage process to determine if the activity is benign or malicious.

```
+-------------------------------------------------------+
|                 4769 Alert Triggered                  |
+-------------------------------------------------------+
                           |
                           v
+-------------------------------------------------------+
|  1. Inspect Target Accounts: Are they machine         |
|     accounts ($) or user service accounts?            |
+-------------------------------------------------------+
                           |
                           v
+-------------------------------------------------------+
|  2. Analyze Source Account: Is it a regular user,     |
|     a service account, or a vulnerability scanner?    |
+-------------------------------------------------------+
                           |
                           v
+-------------------------------------------------------+
|  3. Evaluate Request Rate & Encryption:               |
|     Single ticket or rapid enumeration?               |
|     Is RC4 (0x17) requested unexpectedly?             |
+-------------------------------------------------------+
                           |
                           v
+-------------------------------------------------------+
|  4. Correlate Host Telemetry: Check EDR on source IP  |
|     for unmanaged processes, powershell execution,    |
|     or memory manipulation (e.g., LSASS / tool run).  |
+-------------------------------------------------------+
```

### Step 1: Account Context Triage
* **Who requested the ticket?** Check if `AccountName` belongs to an administrative user, a standard employee, or a known automated service account (e.g., a vulnerability scanner like Nessus). Vulnerability scanners often request service tickets across many hosts during network audits.
* **What are the target services?** If `TargetUserName` lists sensitive tier-0 or tier-1 service accounts (such as SQL service accounts, IIS application pools, or backup software services), the risk profile increases significantly.

### Step 2: Correlate with Endpoint Telemetry (EDR)
Event ID 4769 confirms that a ticket was issued by the Domain Controller, but it does not show *how* the client initiated the request. Map the `ClientAddress` and timestamp back to host-level telemetry (Sysmon or EDR):
* Look for command-line executions matching known offensive tooling:
  * `Rubeus.exe kerberoast`
  * `powershell.exe` executing modules like `Invoke-Kerberoast`
  * `python.exe` executing Impacket's `GetUserSPNs.py`
* Look for unusual network sockets opened by non-standard binaries (e.g., an unassigned binary in `C:\Users\Public\` reaching out to DC port 88).

### Step 3: Check for Escalation or Subsequent Authentication
If an attacker successfully cracks an offline ticket, their next step is often logging into systems using the cracked service account credentials. Check for subsequent **Event ID 4624** (Successful Logon) or **Event ID 4672** (Special Privileges Assigned) involving the target service account from unexpected source IPs.

---

## Common Edge Cases and Detection Pitfalls

1. **Vulnerability Scanners and Management Software**
   Network scanners and IT management platforms (e.g., SCCM, Lansweeper, Nessus) often query Active Directory SPNs during discovery sweeps. This triggers legitimate volume spikes in Event ID 4769 logs. Ensure your detection rules maintain an up-to-date exclusion list for verified scanner service accounts or dedicated IP ranges.

2. **Legacy Applications and RC4 Usage**
   In environments where functional level updates or account configuration updates have been neglected, legitimate applications may still rely on RC4. Simply flagging `0x17` without volume thresholding will generate significant operational noise.

3. **Missing Telemetry (Sub-optimal Auditing)**
   By default, Windows Domain Controllers may not log successful Kerberos service ticket operations. If **Audit Kerberos Service Ticket Operations** is set to "No Auditing" or "Failure Only", Event ID 4769 success events (`0x0`) will not be recorded in the Security log. Ensure success auditing is enabled via Group Policy:
   `Computer Configuration -> Policies -> Windows Settings -> Security Settings -> Advanced Audit Policy Configuration -> Audit Policies -> Account Logon -> Audit Kerberos Service Ticket Operations`.

---

## Remediation and Hardening Recommendations

Detection is crucial, but reducing the attack surface eliminates the impact of Kerberoasting altogether:

* **Implement Group Managed Service Accounts (gMSAs):** For Windows services, transition from standard user accounts to gMSAs. gMSAs use complex, 120-character passwords managed automatically by Active Directory, rendering offline password cracking mathematically infeasible.
* **Enforce AES Encryption:** Disable RC4 support on service accounts by enabling *This account supports Kerberos AES 128 bit encryption* and *This account supports Kerberos AES 256 bit encryption* in AD account properties.
* **Enforce Strong Password Policies:** For service accounts that cannot use gMSAs, enforce password lengths of 25+ characters to resist dictionary and brute-force cracking attempts.
* **Deploy Honey SPNs (Decoy Accounts):** Create decoy user accounts with realistic service names (e.g., `svc_mssql_admin`) and assign them an SPN, but grant them no real permissions. Set up targeted alerts for any Event ID 4769 targeting these accounts. Because no legitimate process will ever request a ticket for a decoy account, any request serves as a high-confidence signal of unauthorized AD enumeration.
