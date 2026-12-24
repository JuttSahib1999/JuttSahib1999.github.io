---
title: "Detecting Shadow Credentials: Directory Auditing, KeyCredentialLink Mechanics, and PKINIT Telemetry"
description: "A deep dive into Active Directory Shadow Credential attacks, focusing on msDS-KeyCredentialLink binary structures, Directory Service auditing, PKINIT pre-authentication telemetry, and detection strategies."
date: "2026-12-24"
tags: ["Cybersecurity", "Security Operations"]
category: "Cyber Security"
difficulty: "Expert"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-24-detecting-shadow-credentials-directory-auditing-keycredentiallink-mechanics-and-.svg"
---

Shadow Credential attacks allow adversaries with rights to modify Active Directory account attributes to achieve persistence or escalate privileges without resetting passwords or triggering traditional credential-dumping alerts. By manipulating the `msDS-KeyCredentialLink` attribute on a target computer or user object, an attacker can provision a self-signed certificate public key pair and authenticate via Kerberos PKINIT (Public Key Cryptography for Initial Authentication in Kerberos).

Because this technique leverages legitimate Active Directory functionality—specifically features introduced in Windows Server 2016 to support Windows Hello for Business (WHfB) and FIDO2 deployment—defenders cannot simply block key credential writes across the domain. Detecting rogue key credential injection requires understanding the underlying binary structure of the `msDS-KeyCredentialLink` attribute, enabling granular Directory Service auditing, and correlating attribute modifications with Kerberos authentication telemetry.

---

## How Shadow Credentials Work

Introduced in Windows Server 2016, Key Credentials allow Active Directory accounts to authenticate using asymmetric key pairs instead of long-term secret passwords. This mechanism underpins key-based authentication for Windows Hello for Business (WHfB) and key-trust device registration.

The public keys used for this authentication model are stored in the target object's `msDS-KeyCredentialLink` attribute as a serialized binary structure called a `KEY_CREDENTIAL_BLOB`. 

When an attacker possesses LDAP write permissions over a target account (such as `GenericAll`, `GenericWrite`, or `WriteProperty` over `msDS-KeyCredentialLink`), the attack unfolds in three distinct steps:

1. **Key Generation:** The attacker generates an RSA key pair locally on their machine.
2. **Attribute Injection:** The attacker formats the public key into a valid `KEY_CREDENTIAL_BLOB` structure and appends it to the target object's `msDS-KeyCredentialLink` attribute via LDAP.
3. **PKINIT Authentication:** The attacker initiates a Kerberos `AS-REQ` (Authentication Service Request) using PKINIT. The request uses the generated private key to sign the pre-authentication data (`PA-PK-AS-REQ`). 

The Key Distribution Center (KDC) reads the target object's `msDS-KeyCredentialLink` attribute, finds the matching public key, verifies the signature in the `AS-REQ`, and issues a valid Kerberos Ticket Granting Ticket (TGT) with full privilege context of the target account (including its PAC).

```
+------------------+         LDAP Modify (msDS-KeyCredentialLink)          +-----------------------+
| Attacker Machine | ----------------------------------------------------> | Active Directory Domain|
+------------------+                                                       | Controller (LDAP)     |
         |                                                                 +-----------------------+
         |                                                                             |
         | Kerberos AS-REQ (PA-PK-AS-REQ using Private Key)                            | Key stored in
         +------------------------------------------------------------------+          | directory
                                                                            |          v
                                                                   +-----------------------+
                                                                   |      KDC Engine       |
                                                                   | (Validates via public |
                                                                   | key in AD attribute)  |
                                                                   +-----------------------+
                                                                               |
         +------------------------------------------------------------------+
         | AS-REP (Returns TGT containing target account SID and PAC)
         v
+------------------+
| Compromised TGT  |
+------------------+
```

Because the target account's `unicodePwd` attribute remains untouched, no password reset event occurs, and the owner of the account is unaware that an alternative authentication path has been established.

---

## Deconstructing the `msDS-KeyCredentialLink` Binary Structure

To effectively analyze and hunt for rogue key credentials, we need to inspect what is actually written into the LDAP database.

The `msDS-KeyCredentialLink` attribute contains a BER-encoded string representing one or more key credential structures. At its core, the binary blob follows this layout:

```
[4 Bytes: Version] [4 Bytes: Length] [Repeated KEY_CREDENTIAL_ENTRY structures]
```

Each entry in the array consists of a TLV-like (Type-Length-Value) structure containing specific metadata flags:

| Key Entry ID | Identifier Name | Type | Description |
| :--- | :--- | :--- | :--- |
| `0x01` | `KeyId` | 32-byte SHA-256 Hash | SHA-256 hash of the public key raw bytes. |
| `0x02` | `KeyHash` | Variable | Optional hash identifier used for indexing. |
| `0x03` | `KeyMaterial` | Variable | The raw ASN.1 encoded RSA public key. |
| `0x04` | `KeyUsage` | 1 byte | Indicates credential usage (e.g., `0x01` for NGC / WHfB). |
| `0x05` | `KeySource` | 1 byte | Source classification (`0x00` AD, `0x01` Entra ID / Azure AD, `0x02` Hybrid). |
| `0x06` | `DeviceId` | 16-byte GUID | GUID of the registering device (if associated with DRS). |
| `0x07` | `CustomKeyInformation` | Variable | Flags indicating creation context and key properties. |
| `0x08` | `CreationTime` | 8-byte FILETIME | 64-bit integer timestamp when the key was created. |

Attacks executed via tools like `pyWhisker`, `Rubeus`, or `Whispersmith` inject key structures that often exhibit distinct anomalies compared to legitimate WHfB enrolments:

- **Missing DeviceId (`0x06`):** Offensively generated key blobs often omit the `DeviceId` payload because the key was created outside of a formal Device Registration Service (DRS) workflow.
- **Unusual KeySource (`0x05`):** Standard Windows Hello provisioning sets explicit source tags. Offensive tools may omit this byte entirely or default to generic values.
- **CreationTime Mismatch:** The embedded `CreationTime` (`0x08`) field in an offensive payload might diverge from the Active Directory replication timestamp recorded in metadata (`msDS-ReplAttributeMetaData`).

---

## Telemetry Sources and Auditing Requirements

To detect Shadow Credential operations, two primary Windows log sources must be enabled and audited on your Domain Controllers: **Directory Service Changes** and **Kerberos Authentication Service**.

### 1. Advanced Audit Policy Configuration

Ensure the following audit policies are set via GPO across all Domain Controllers:

- **Audit Directory Service Changes:** Success
- **Audit Kerberos Authentication Service:** Success and Failure

### 2. SACL Configuration for `msDS-KeyCredentialLink`

By default, Active Directory does not generate Event ID 5136 for every attribute write unless System Access Control Lists (SACLs) are configured to audit LDAP modifications on the target objects.

To audit key credential modifications:
1. Open `Active Directory Users and Computers` (with Advanced Features enabled).
2. Right-click the target Organizational Unit (OU) or domain root, select **Properties** -> **Security** -> **Advanced** -> **Auditing**.
3. Add an auditing entry for `Everyone` or `Authenticated Users`.
4. Set **Type** to `Success`, **Applies to** to `Descendant User objects` and `Descendant Computer objects`.
5. Under **Permissions / Properties**, check `Write msDS-KeyCredentialLink`.

---

## Telemetry Analysis: Directory Audit Event ID 5136

When a key credential is added to an account, the Domain Controller generates **Event ID 5136** (`A directory service object was modified`).

### Example Event 5136 Log Parsing

```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>5136</EventID>
    <Channel>Security</Channel>
    <Computer>DC01.lab.local</Computer>
  </System>
  <EventData>
    <Data Name="OpCorrelationID">{A1B2C3D4-E5F6-7890-1234-56789ABCDEF0}</Data>
    <Data Name="AppCorrelationID">-</Data>
    <Data Name="SubjectUserSid">S-1-5-21-382947192-293847192-1029384-1105</Data>
    <Data Name="SubjectUserName">svc_deployment</Data>
    <Data Name="SubjectDomainName">LAB</Data>
    <Data Name="SubjectLogonId">0x3e7a12</Data>
    <Data Name="DSName">lab.local</Data>
    <Data Name="DSType">Active Directory Domain Services</Data>
    <Data Name="ObjectDN">CN=WS01-FINANCE,OU=Workstations,DC=lab,DC=local</Data>
    <Data Name="ObjectGUID">{11223344-5566-7788-9900-AABBCCDDEEFF}</Data>
    <Data Name="ObjectClass">computer</Data>
    <Data Name="AttributeLDAPDisplayName">msDS-KeyCredentialLink</Data>
    <Data Name="AttributeSyntaxOID">2.5.5.10</Data>
    <Data Name="AttributeValue">B:1024:B3A0...[Truncated Hex Raw Blob]...</Data>
    <Data Name="OperationType">Value Added</Data>
  </EventData>
</Event>
```

### Key Fields to Examine in Event 5136

1. **`SubjectUserName` / `SubjectUserSid`:** The identity performing the LDAP update. In a legitimate WHfB scenario, this is often a dedicated Device Registration Service account, a Domain Controller machine account (`DC01$`), or the user provisioning their own device. If an arbitrary service account or an unexpected user modifies a high-privilege computer object (e.g., Domain Controller) or a sensitive user, this is high-confidence malicious activity.
2. **`ObjectDN`:** The target account being modified. Shadow Credentials targeting Tier-0 accounts (Domain Admins, Key Distribution Center accounts, or computer objects corresponding to critical infrastructure) represent immediate compromised state.
3. **`OperationType`:** Shadow credential injection appears as `Value Added`. If an attacker cleans up their artifact after obtaining a TGT, you will see a subsequent Event 5136 with `OperationType` = `Value Deleted`.

---

## Telemetry Analysis: Kerberos PKINIT Event ID 4768

Once the key credential is injected, the attacker will attempt to authenticate using PKINIT to retrieve a TGT. This step generates **Event ID 4768** (`A Kerberos authentication ticket (TGT) was requested`) on the KDC.

### PKINIT Indicators in Event 4768

Standard password-based Kerberos requests use Pre-Authentication Type `2` (`PA-ENC-TIMESTAMP`). In contrast, key-trust PKINIT authentication uses:

- **Pre-Authentication Type:** `16` (`PA-PK-AS-REQ`) or `17` (`PA-PK-AS-REP_OLD`).
- **Certificate Fields:** When standard smart card certificates (issued by an Active Directory Certificate Services Enterprise CA) are used, Event 4768 includes fields like `CertIssuerName`, `CertSerialNumber`, and `CertThumbprint`.
- **Shadow Credential Anomaly:** When using `msDS-KeyCredentialLink`, the authentication does **not** rely on a X.509 certificate issued by a trusted CA. The KDC validates the signature directly against the public key stored in the attribute. As a result, PKINIT pre-authentication occurs (`PreAuthType = 16`), but traditional enterprise certificate details in the log are either missing or contain blank/null fields.

```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4768</EventID>
    <Channel>Security</Channel>
    <Computer>DC01.lab.local</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">WS01-FINANCE$</Data>
    <Data Name="TargetDomainName">LAB.LOCAL</Data>
    <Data Name="TargetSid">S-1-5-21-382947192-293847192-1029384-1105</Data>
    <Data Name="ServiceName">krbtgt</Data>
    <Data Name="ServiceSid">S-1-5-21-382947192-293847192-1029384-502</Data>
    <Data Name="TicketOptions">0x40810010</Data>
    <Data Name="Status">0x0</Data>
    <Data Name="TicketEncryptionType">0x12</Data> <!-- AES256-CTS-HMAC-SHA1-96 -->
    <Data Name="PreAuthType">16</Data> <!-- PA-PK-AS-REQ -->
    <Data Name="CertIssuerName"></Data> <!-- Empty or null CA name -->
    <Data Name="CertSerialNumber"></Data>
    <Data Name="CertThumbprint"></Data>
    <Data Name="IpAddress">10.0.4.55</Data>
    <Data Name="IpPort">51204</Data>
  </EventData>
</Event>
```

---

## Detection Engineering Strategies

To detect Shadow Credential abuse, detection engineers should deploy a multi-layered detection strategy covering LDAP modifications, PKINIT anomalies, and temporal correlation.

### 1. Detecting Unexpected `msDS-KeyCredentialLink` Modifications (KQL)

This query detects any addition to `msDS-KeyCredentialLink` where the actor is not an authorized provisioning account or machine account performing legitimate self-enrollment.

```kql
SecurityEvent
| where EventID == 5136
| where EventData contains "msDS-KeyCredentialLink"
| parse EventData with * '<Data Name="AttributeLDAPDisplayName">' AttributeName '</Data>' *
| parse EventData with * '<Data Name="OperationType">' OperationType '</Data>' *
| parse EventData with * '<Data Name="ObjectDN">' TargetObject '</Data>' *
| parse EventData with * '<Data Name="SubjectUserName">' SubjectUser '</Data>' *
| parse EventData with * '<Data Name="SubjectDomainName">' SubjectDomain '</Data>' *
| parse EventData with * '<Data Name="AttributeValue">' RawAttributeValue '</Data>' *
| where AttributeName == "msDS-KeyCredentialLink" and OperationType == "Value Added"
// Exclude legitimate DRS service accounts or self-enrollment heuristics if applicable
| extend AccountModified = extract(@"CN=([^,]+)", 1, TargetObject)
| project TimeGenerated, Computer, SubjectDomain, SubjectUser, AccountModified, TargetObject, RawAttributeValue
```

### 2. Detecting Shadow Credential PKINIT Authentication (KQL)

Detect Kerberos TGT requests using PKINIT (`PreAuthType == 16` or `17`) where enterprise certificate details are absent, pointing to raw Key Credential authentication.

```kql
SecurityEvent
| where EventID == 4768
| parse EventData with * '<Data Name="PreAuthType">' PreAuthType '</Data>' *
| parse EventData with * '<Data Name="CertIssuerName">' CertIssuerName '</Data>' *
| parse EventData with * '<Data Name="TargetUserName">' TargetUserName '</Data>' *
| parse EventData with * '<Data Name="IpAddress">' IpAddress '</Data>' *
| where PreAuthType in ("16", "17")
| where isempty(CertIssuerName) or CertIssuerName == "-"
| project TimeGenerated, Computer, TargetUserName, IpAddress, PreAuthType, CertIssuerName
```

### 3. Correlation: LDAP Write Followed by PKINIT Request

High-confidence detections can be built by correlating an `msDS-KeyCredentialLink` write with a PKINIT TGT request for the same target account within a short time window (e.g., 5 to 10 minutes).

```kql
let TimeWindow = 10m;
let KeyWrites = 
    SecurityEvent
    | where EventID == 5136
    | parse EventData with * '<Data Name="AttributeLDAPDisplayName">' AttributeName '</Data>' *
    | parse EventData with * '<Data Name="OperationType">' OperationType '</Data>' *
    | parse EventData with * '<Data Name="ObjectDN">' TargetObject '</Data>' *
    | parse EventData with * '<Data Name="SubjectUserName">' ActorUser '</Data>' *
    | where AttributeName == "msDS-KeyCredentialLink" and OperationType == "Value Added"
    | extend TargetAccount = tolower(extract(@"CN=([^,]+)", 1, TargetObject))
    | project WriteTime = TimeGenerated, ActorUser, TargetAccount, TargetObject;
let PKINITAuths = 
    SecurityEvent
    | where EventID == 4768
    | parse EventData with * '<Data Name="PreAuthType">' PreAuthType '</Data>' *
    | parse EventData with * '<Data Name="TargetUserName">' TargetAccountRaw '</Data>' *
    | parse EventData with * '<Data Name="IpAddress">' SourceIP '</Data>' *
    | where PreAuthType in ("16", "17")
    | extend TargetAccount = tolower(replace_string(TargetAccountRaw, "$", ""))
    | project AuthTime = TimeGenerated, TargetAccount, SourceIP, PreAuthType;
KeyWrites
| join kind=inner (PKINITAuths) on TargetAccount
| where AuthTime between (WriteTime .. (WriteTime + TimeWindow))
| project WriteTime, AuthTime, ActorUser, TargetAccount, SourceIP, TargetObject
```

---

## Edge Cases, False Positives, and Telemetry Limitations

### 1. Windows Hello for Business (WHfB) Noise
Environments deploying WHfB in Key Trust mode will naturally generate a large volume of `msDS-KeyCredentialLink` write operations during device enrollment. 

To baseline effectively:
- Filter writes originating from legitimate WHfB provisioning service accounts or Microsoft Intune connector accounts.
- Verify whether the modified object's `msDS-KeyCredentialLink` payload includes valid `DeviceId` (GUID) structures matching known Azure AD / Entra ID registered devices.

### 2. LDAP Over TLS / SASL Encryption Gaps
Network-based inspection tools (Zeek, Suricata, Network TAP) inspecting port `389` or `636` will usually miss the attribute modification payload due to TLS encryption (LDAPS) or SASL signing/sealing on LDAP sessions. Defenders **must not rely on network packet capture** for identifying `msDS-KeyCredentialLink` writes; host-level Active Directory auditing (Event ID 5136) is mandatory.

### 3. Rapid Artifact Cleanup
Sophisticated attackers often execute the attack lifecycle in a tightly scripted loop:
1. Write key credential to target via LDAP (Event 5136 - `Value Added`).
2. Request TGT via PKINIT (Event 4768).
3. Immediately delete the added key credential via LDAP (Event 5136 - `Value Deleted`).

If your SOC only looks at current state Active Directory snapshots (e.g., periodic LDAP sweeps or BloodHound collectors), the injected credential will no longer exist. Real-time streaming log ingestion of Event 5136 is required to catch short-lived key modifications.

---

## Defense and Hardening Recommendations

To mitigate the risk of Shadow Credential attacks, security teams should combine access control hardening with automated monitoring:

1. **Audit and Restrict Active Directory ACLs:**
   Use tools like `BloodHound` or custom PowerShell scripts (`Get-Acl`) to audit write permissions across administrative and high-value computer/user objects. Strip unneeded `GenericAll`, `WriteProperty`, or `Write-msDS-KeyCredentialLink` rights from delegated users or unmanaged service accounts.

2. **Restrict Tier-0 ACL Modifications:**
   Ensure non-administrative users cannot edit properties of Tier-0 computer objects (Domain Controllers, ADFS servers, PKI infrastructure). Pay special attention to domain join rights; excessive delegation on computer objects frequently opens paths to key credential abuse.

3. **Enforce Protected Users Group:**
   Place high-privilege administrative accounts into the **Protected Users** security group. While Protected Users can still use Kerberos, restricting delegation and monitoring PKINIT usage across this population limits the operational window for abuse.

4. **Automate Key Credential Parsing:**
   Deploy directory analysis scripts or SIEM automation rules to periodically parse existing `msDS-KeyCredentialLink` attributes across all domain objects. Flag keys missing `DeviceId` fields or containing anomalous `CreationTime` structures for forensic review.

---

## Summary Checklist for Threat Hunters

| Investigation Step | Source | Search Criteria / Indicator |
| :--- | :--- | :--- |
| **1. Detect Key Injection** | Security Event Log (DCs) | **Event ID 5136** where `AttributeLDAPDisplayName` = `msDS-KeyCredentialLink` and `OperationType` = `Value Added`. |
| **2. Identify Actor** | Event ID 5136 | Inspect `SubjectUserName` and `SubjectUserSid`. Flag non-DRS/non-admin users modifying target objects. |
| **3. Detect PKINIT Abuse** | Security Event Log (DCs) | **Event ID 4768** with `PreAuthType` = `16` or `17` and missing enterprise `CertIssuerName`. |
| **4. Check Key Structure** | Active Directory Powershell / LDP | Extract `msDS-KeyCredentialLink` raw bytes. Parse binary structures to verify missing `DeviceId` (`0x06`) or unusual `KeySource` (`0x05`). |
| **5. Correlate Events** | SIEM / KQL | Pair Event 5136 key writes with Event 4768 PKINIT requests for the same target within a short timeframe. |
