---
title: "Detecting DCSync Attacks: MS-DRSR RPC Mechanics, Directory Auditing, and Detection Engineering"
description: "A practical guide to DCSync attack mechanics, analyzing MS-DRSR RPC interfaces, configuring Event ID 4662 SACLs, baselining legitimate replication, and addressing telemetry gaps."
date: "2026-12-10"
tags: ["Cybersecurity", "Detection Engineering", "Active Directory", "Threat Hunting"]
category: "Cyber Security"
difficulty: "Expert"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-10-detecting-dcsync-attacks-ms-drsr-rpc-mechanics-directory-auditing-and-detection-.svg"
---

DCSync allows an attacker with sufficient active directory privileges to request password hashes and sensitive credential data directly from a Domain Controller (DC) without executing code on the DC itself. Instead of injecting into `lsass.exe` on a domain controller—which triggers memory monitoring, handle audits, and EDR detections—the attacker interacts with the DC over the network using legitimate Active Directory management protocols.

To effectively detect DCSync, detection engineers must understand how the Directory Replication Service Remote Protocol (MS-DRSR) operates over RPC, how Active Directory object auditing generates Windows Event ID 4662 telemetry, and how to filter out legitimate replication traffic from tools like Microsoft Entra Connect and legit DC-to-DC synchronization.

---

## Protocol Mechanics: MS-DRSR and RPC

DCSync simulates the behavior of a legitimate Domain Controller attempting to replicate directory objects. It leverages the MS-DRSR protocol via the Microsoft Remote Procedure Call (MSRPC) interface `drsuapi`.

When tools like Mimikatz (`lsadump::dcsync`), Impacket (`dcsync.py`), or Cobalt Strike execute a DCSync request, the client initiates an RPC bind to the `drsuapi` interface and issues specific Remote Procedure Calls to pull object data from the Active Directory Ntds.dit database.

### Key Protocol Identifiers

* **RPC Interface UUID:** `e3514235-4b06-11d1-ab04-00c04fc2dcd2` (`drsuapi`)
* **RPC Syntax Version:** `1.0`
* **Primary RPC Opnum for Replication:** `IDL_DRSGetNCChanges` (Opnum 3)

The operation sequence typically follows this flow:

```
Attacker Machine                     Target Domain Controller
       |                                       |
       | ------ RPC Bind (drsuapi UUID) -----> |
       | <----- RPC Bind Ack ----------------- |
       |                                       |
       | ------ IDL_DRSBind (Opnum 1) -------> |
       | <----- IDL_DRSBind Response --------- |
       |                                       |
       | ------ IDL_DRSGetNCChanges (Opnum 3)-> |
       | <----- Extended Naming Context Data - | (Contains password hashes, krbtgt, etc.)
```

During the `IDL_DRSGetNCChanges` call, the client requests specific attribute vectors for directory objects (such as `unicodePwd`, `dBCSPwd`, or `supplementalCredentials`). Access control for this RPC operation is verified against permissions granted on the Active Directory Domain Head object (`domainDNS`).

---

## Required Permissions and Extended Rights

A security principal does not need to be a member of `Domain Admins` to execute a DCSync attack. Instead, the account only requires three specific Extended Rights on the root domain object:

| Extended Right Name | Schema GUID | Description |
| :--- | :--- | :--- |
| **DS-Replication-Get-Changes** | `1131f6aa-9c0e-11d1-f79f-00c04fc2dcd2` | Allows replicating changes from a partition (basic metadata). |
| **DS-Replication-Get-Changes-All** | `19161b86-e186-11d0-b407-00a0c9034836` | Allows replicating secret data, including secret attributes (password hashes). |
| **DS-Replication-Get-Changes-In-Filtered-Set** | `89e2806b-6621-4d70-b981-b25001693f56` | Used primarily by Read-Only Domain Controllers (RODCs) to fetch filtered attribute sets. |

To pull full password hashes (such as `krbtgt` or arbitrary user NTLM/AES keys), an account must possess **`DS-Replication-Get-Changes-All`**. By default, this permission is granted only to `Domain Controllers`, `Enterprise Domain Controllers`, and `Administrators`. However, misconfigurations, delegated synchronization accounts, or persistence mechanisms (such as backdooring SACLs/DACLs) frequently leave non-DC accounts with this rights assignment.

---

## Telemetry Sources & Audit Configuration

Detecting DCSync can be approached from two distinct analytical vantage points: **Directory Service Access Auditing (Host Logs)** and **Network Telemetry (MSRPC / RPC Tracing)**.

### 1. Enabling Directory Service Access Auditing (Event ID 4662)

To generate audit events on Domain Controllers when replication rights are requested, Directory Service Access auditing must be explicitly enabled and paired with a System Access Control List (SACL) on the domain object.

#### Step A: Advanced Audit Policy
Enable **Audit Directory Service Access** on all Domain Controllers via GPO:

`Computer Configuration -> Policies -> Windows Settings -> Security Settings -> Advanced Audit Policy Configuration -> Audit Policies -> DS Access -> Audit Directory Service Access` -> **Success**

#### Step B: Domain Head SACL Configuration
Audit events will not populate unless the root domain object's SACL explicitly records successful access for `Control Access` operations.

To verify or set the SACL using PowerShell:

```powershell
Import-Module ActiveDirectory

# Define Domain DN and SACL parameters
$domainDN = (Get-ADDomain).DistinguishedName
$acl = Get-Acl -Path "AD:\$domainDN" -Audit

# Look for existing Success SACLs covering Extended Rights for Everyone/Authenticated Users
$acl.Audit | Where-Object { $_.AuditFlags -match "Success" } | Select-Object IdentityReference, ActiveDirectoryRights, InheritedObjectType
```

Ensure a Success Audit Entry exists on the Domain Head for **Everyone** or **Authenticated Users**, set to audit **Control Access** (`0x00000010`).

---

## Event Log Analysis: Windows Event ID 4662

When a DCSync request occurs and SACLs are properly configured, Domain Controllers log **Event ID 4662** (`An operation was performed on an object`) in the Security event log.

### Key Event Fields

```text
Log Name:      Security
Source:        Microsoft-Windows-Security-Auditing
Event ID:      4662
Task Category: Directory Service Access
Level:         Information

Subject:
    Security ID:        DOMAIN\attacker_account
    Account Name:       attacker_account
    Account Domain:     DOMAIN
    Logon ID:           0x3E7

Object:
    Server:             ds
    Type:               domainDNS
    Name:               DC=lab,DC=local
    InheritedObjectType: {00000000-0000-0000-0000-000000000000}

Operation:
    Operation Type:     Object Access
    Accesses:           Control Access
    Access Mask:        0x10
    Properties:         Control Access
                        {19161b86-e186-11d0-b407-00a0c9034836}
                        {bf967a86-0de6-11d0-a285-00aa003049e2}
```

### Critical Telemetry Signatures in Event 4662

1. **ObjectType:** `{bf967a86-0de6-11d0-a285-00aa003049e2}` (Schema GUID for `domainDNS`).
2. **AccessMask:** `0x10` or `0x100` (indicates Extended Right / Control Access).
3. **Properties (Extended Rights GUIDs):** Must contain `{19161b86-e186-11d0-b407-00a0c9034836}` (`DS-Replication-Get-Changes-All`) or `{1131f6aa-9c0e-11d1-f79f-00c04fc2dcd2}` (`DS-Replication-Get-Changes`).

---

## Detection Engineering & Queries

### KQL Query (Azure Sentinel / Microsoft Defender for Identity)

The following Kusto Query Language (KQL) query isolates Event ID 4662 events matching replication extended rights requested by non-DC computer accounts and non-standard service accounts.

```kql
SecurityEvent
| where EventID == 4662
| where AccessMask in~ ("0x10", "0x100")
// Check for Extended Rights GUIDs corresponding to DS-Replication-Get-Changes-All or DS-Replication-Get-Changes
| where EventData has "19161b86-e186-11d0-b407-00a0c9034836" or EventData has "1131f6aa-9c0e-11d1-f79f-00c04fc2dcd2"
| extend SubjectAccount = SubjectUserName,
         SubjectDomain = SubjectDomainName,
         SubjectLogonId = SubjectLogonId,
         ObjectType = extract(@"ObjectType:\s+\{([A-Fa-f0-9\-]+)\}", 1, EventData),
         Properties = extract(@"Properties:\s+([^\r\n]+)", 1, EventData)
// Filter out legitimate Domain Controller computer accounts (typically ending in $)
// Note: Perform explicit baselining for Microsoft Entra Connect / Azure AD Connect service accounts
| where not(SubjectAccount endswith "$")
| project TimeGenerated, Computer, SubjectDomain, SubjectAccount, SubjectLogonId, ObjectType, Properties, EventData
```

### Sigma Rule Logic

Here is a structured Sigma rule capturing high-confidence DCSync indicators from Security Event ID 4662:

```yaml
title: Potential DCSync - Directory Replication Right Requested
id: 5a25032d-2849-4171-a477-96a2e225adab
status: experimental
description: Detects directory replication access requests (DCSync) performed by accounts that are not legitimate Domain Controllers.
author: Abdul Muqeet Tabraiz
date: 2026-12-10
tags:
    - attack.credential_access
    - attack.t1003.006
logsource:
    product: windows
    service: security
detection:
    selection_event:
        EventID: 4662
        AccessMask:
            - '0x10'
            - '0x100'
    selection_guids:
        Properties|contains:
            - '19161b86-e186-11d0-b407-00a0c9034836' # DS-Replication-Get-Changes-All
            - '1131f6aa-9c0e-11d1-f79f-00c04fc2dcd2' # DS-Replication-Get-Changes
    filter_dcs:
        SubjectUserName|endswith: '$'
    condition: selection_event and selection_guids and not filter_dcs
falsepositives:
    - Microsoft Entra Connect / Azure AD Connect synchronization service accounts (e.g., MSOL_*)
    - Migration software (e.g., Quest ADMT)
level: high
```

---

## Network-Level Detection Opportunities

Event logs can be tampered with or disabled, making network inspection a critical complementary telemetry stream. Network sensors (such as Zeek, Suricata, or network TAP telemetry) can inspect MSRPC protocol traffic directly.

### Zeek MSRPC Tracing

In Zeek, RPC binds and calls can be parsed using the MSRPC analyzer. When monitoring traffic to Domain Controller IP addresses on port 135 (RPC Endpoint Mapper) and ephemeral RPC ports:

1. **RPC Endpoint Mapper Query:** Requesting binding for UUID `e3514235-4b06-11d1-ab04-00c04fc2dcd2`.
2. **Operation:** Executing Opnum 3 (`IDL_DRSGetNCChanges`).
3. **Condition:** The source IP address does not belong to a known, authorized Domain Controller IP subnet.

Example Zeek Script Signature Concept:

```zeek
event dce_rpc_request(c: connection, fid: count, ctx_id: count, opnum: count, stub: string)
{
    # Interface UUID for drsuapi: e3514235-4b06-11d1-ab04-00c04fc2dcd2
    if ( c$dce_rpc$uuid == "e3514235-4b06-11d1-ab04-00c04fc2dcd2" && opnum == 3 )
    {
        if ( c$id$orig_h not in legitimate_dc_ips )
        {
            NOTICE([$note=DCSync_Attempt_Detected,
                    $msg=fmt("Non-DC host %s initiated IDL_DRSGetNCChanges to DC %s", c$id$orig_h, c$id$resp_h),
                    $conn=c]);
        }
    }
}
```

---

## False Positives & Baselining

A common pitfall when deploying DCSync detections is assuming *only* Domain Controllers make `DS-Replication-Get-Changes-All` requests. Modern enterprise environments feature several legitimate non-DC callers that must be explicitly baselined:

### 1. Microsoft Entra Connect (Formerly Azure AD Connect)
Entra Connect uses a dedicated service account (often formatted as `MSOL_xxxxxxxxxxxx` or a custom service account name) to perform Password Hash Synchronization (PHS) from Active Directory to Microsoft Entra ID. This service account requires `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` rights.

* **Baselining Strategy:** Scope the detection rule to exclude the precise service account SID/Name **and** verify that the source IP address corresponds exclusively to the dedicated Entra Connect server host.

### 2. Read-Only Domain Controllers (RODCs)
RODCs replicate directory partitions, but typically request filtered attribute sets using `DS-Replication-Get-Changes-In-Filtered-Set` (`89e2806b-6621-4d70-b981-b25001693f56`).

* **Baselining Strategy:** Ensure rules differentiate between full partition replication (`Get-Changes-All`) and RODC filtered replication. Ensure RODC computer accounts are added to DC baseline groups.

### 3. Migration and Identity Management Tooling
Tools such as Quest Active Directory Migration Tool (ADMT), Identity Management solutions (Ping, Okta AD Agents with PHS), and PAM platforms may invoke replication interfaces during user migration or credential vaulting.

---

## Technical Edge Cases & Detection Gaps

Threat actors continuously evolve their tactics to bypass simple rule constructs. Detection engineers should account for the following technical edge cases:

### 1. Account Impersonation and Machine Account Creation
If an attacker creates a rogue computer account in the domain (e.g., via `ms-DS-MachineAccountQuota`) and grants it replication rights, filtering purely by `SubjectUserName endswith '$'` will suppress the alert. 
* **Mitigation:** Validate computer accounts against an authoritative list of actual Domain Controller SIDs or Organizational Units (OUs), rather than relying on character suffixes like `$`.

### 2. Encrypted RPC Payload Inspection Gaps
MSRPC traffic for `drsuapi` usually negotiates packet privacy (`RPC_C_AUTHN_LEVEL_PKT_PRIVACY`). This encrypts the RPC stub data using Kerberos/NTLM session keys. Network sensors that inspect packet payloads without SSL/MSRPC decryption capabilities will see the initial `drsuapi` bind request, but will be unable to decode the internal Opnum 3 parameters or requested extended rights GUIDs.
* **Mitigation:** Pair network RPC bind monitoring with host-based Event 4662 log auditing and ETW tracing (`Microsoft-Windows-RPC` and `Microsoft-Windows-ActiveDirectoryDomainServices`).

### 3. Missing SACLs on Domain Head
If an administrator removes or alters the domain head SACL, Event 4662 will fail to log, creating a massive telemetry blind spot.
* **Mitigation:** Implement automated configuration monitoring (e.g., via PowerShell or audit scripts) to continuously alert on modifications to the domain head Security Descriptor (`nTSecurityDescriptor`).

---

## Practical Defensive Recommendations

To reduce the attack surface for DCSync and improve defensive visibility:

1. **Audit Extended Rights Audit Delegations:** Regularly audit the Active Directory domain root for explicit assignments of `DS-Replication-Get-Changes-All` and `DS-Replication-Get-Changes`. Revoke these permissions from any account that is not an active Domain Controller or an authorized synchronization agent.
   ```powershell
   # Querying accounts with DCSync rights via PowerView (or equivalent AD ACL inspection tools)
   Get-DomainObjectAcl -SearchBase (Get-Domain).distinguishedName -ResolveGUIDs | 
     Where-Object { 
       ($_.ObjectAceType -eq 'DS-Replication-Get-Changes-All' -or $_.ObjectAceType -eq 'DS-Replication-Get-Changes') -and 
       ($_.AccessControlType -eq 'Allow') 
     } | Select-Object SecurityIdentifier, IdentityReferenceName, ObjectAceType
   ```
2. **Restrict RPC Interfaces using WFP / RPC Firewall:** Utilize the Windows Filtering Platform (WFP) or tools like RPC Firewall to restrict MSRPC `drsuapi` interface bindings (`e3514235-4b06-11d1-ab04-00c04fc2dcd2`) on Domain Controllers, allowing incoming requests only from trusted DC IP addresses and specific authorized server IPs.
3. **Deploy Tier 0 Privileged Access Workstations (PAWs):** Enforce strict administrative tiering. Access to credentials capable of assigning replication rights must be isolated to Tier 0 assets.
4. **Enforce Security Incident Response Playbooks:** Treat any unverified Event 4662 matching `DS-Replication-Get-Changes-All` from a non-DC host as a **Severity 1 Security Incident**. Assume the entire domain credential database has been compromised and prepare for domain recovery procedures (including rotating the `krbtgt` password twice).

---

## Wrapping Up

DCSync remains one of the most reliable domain dominance techniques because it leverages built-in, essential Active Directory management protocols. Detecting it successfully requires moving beyond simple string-matching filters. 

By combining host-level Event ID 4662 telemetry, proper SACL configurations on the Domain Head, network RPC interface monitoring, and rigid computer account baselining, detection engineers can reliably surface unauthorized replication requests before attackers leverage harvested credentials for lateral movement or persistence.
