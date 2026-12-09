---
title: "Detecting Access Token Manipulation: Telemetry, Win32 API Mechanics, and Detection Gaps"
description: "An operational deep dive into Windows token impersonation and primary token assignment, examining Win32 API execution chains, Sysmon and ETW telemetry signals, and practical detection logic."
date: "2026-12-09"
tags: ["Cybersecurity", "Detection Engineering", "Windows Internals", "Threat Hunting"]
category: "Cyber Security"
difficulty: "Advanced"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-09-detecting-access-token-manipulation-telemetry-win32-api-mechanics-and-detection-.svg"
---

Access tokens form the core boundary of user identity and authorization in the Windows operating system. Every process and thread executing on behalf of a user carries a security context encapsulated within an access token object managed by the kernel (`ntoskrnl.exe`). 

During post-exploitation, attackers frequently tamper with access tokens to execute actions under elevated rights—typically escalating from a low-privilege web service context to `NT AUTHORITY\SYSTEM`—or to move laterally across domain resources by impersonating logged-on domain administrators. Techniques such as Potato-style local privilege escalations (JuicyPotato, PrintSpoofer, SweetPotato) and post-exploitation framework modules (such as Cobalt Strike's `impersonate` or Meterpreter's `incognito`) rely entirely on token manipulation APIs built directly into the Windows OS.

Detecting token manipulation requires looking past simple process launch monitoring and analyzing handle acquisition, Win32 API execution patterns, and privilege assignments.

---

## Anatomy of Windows Access Tokens

An access token (`TOKEN` structure in kernel memory) contains security information for a logon session:

- **Security Identifier (SID):** Identifies the user account and user groups.
- **Privileges:** Specific administrative rights granted to the account (e.g., `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`).
- **Default DACL:** Discretionary Access Control List applied to objects created by the process/thread.
- **Token Type:** Either a **Primary Token** (associated with a process representing its default security context) or an **Impersonation Token** (assigned to a thread allowing it to act under a different identity temporary).
- **Impersonation Level:** Ranging from `SecurityAnonymous` up to `SecurityDelegation`. Threat actors require at least `SecurityImpersonation` (level 2) or `SecurityDelegation` (level 3) to execute system calls or access resources under the impersonated identity.

```
+-------------------------------------------------------------------+
|                        Kernel Access Token                        |
+-------------------------------------------------------------------+
| User SID: S-1-5-18 (NT AUTHORITY\SYSTEM)                          |
| Group SIDs: Administrators, Authenticated Users, etc.            |
| Privileges: SeAssignPrimaryTokenPrivilege, SeImpersonatePrivilege |
| Token Type: TokenPrimary / TokenImpersonation                     |
| Impersonation Level: SecurityImpersonation (Level 2)              |
+-------------------------------------------------------------------+
```

### The API Execution Path

An attacker attempting token theft or impersonation typically follows one of two distinct API flow patterns depending on whether they steal an existing token from a running process or impersonate a client over an IPC mechanism (such as a Named Pipe).

#### Pattern A: Direct Token Theft from a Running Process

1. **Obtain Process Handle:** The attacker process calls `OpenProcess` to get a handle to a target high-privilege process (e.g., `lsass.exe`, `winlogon.exe`, or `services.exe`).
2. **Open Process Token:** The process invokes `OpenProcessToken` requesting rights such as `TOKEN_DUPLICATE` (`0x0002`) or `TOKEN_QUERY` (`0x0008`).
3. **Duplicate the Token:** The process calls `DuplicateTokenEx` to create a duplicate impersonation token or primary token specifying desired access rights and impersonation level (`SecurityImpersonation`).
4. **Apply Security Context:**
   - **For Thread Impersonation:** The thread executes `SetThreadToken` or `ImpersonateLoggedOnUser` to execute code within the current process context under the stolen security context.
   - **For New Process Launch:** The thread calls `CreateProcessWithTokenW` or `CreateProcessAsUserW` to spawn an entirely new binary (e.g., `cmd.exe`) carrying the stolen primary token.

```
[ Attacker Process ]
       │
       ├──> OpenProcess(lsass.exe) ──> Returns Process Handle
       ├──> OpenProcessToken(Handle, TOKEN_DUPLICATE) ──> Returns Token Handle
       ├──> DuplicateTokenEx(Token Handle, SecurityImpersonation) ──> New Token
       └──> CreateProcessWithTokenW(New Token, "cmd.exe") ──> Elevated Process
```

#### Pattern B: Coerced IPC Authentication and Impersonation

In exploits like PrintSpoofer or PipePotato, the attacker creates a rogue Named Pipe server and coerces a high-privilege service (running under `NT AUTHORITY\SYSTEM`) to connect to it.

1. **Create Pipe:** Attacker creates a named pipe (e.g., `\\.\pipe\testpipe`).
2. **Coerce Service:** Attacker triggers a local RPC interface (e.g., Print Spooler or RpcEptRef) to write to the pipe.
3. **Impersonate Client:** When `SYSTEM` connects, the attacker executes `ImpersonateNamedPipeClient`. This built-in Win32 API retrieves the token of the connecting client and assigns it to the calling thread.
4. **Spawn Process:** If the attacker holds `SeImpersonatePrivilege` or `SeAssignPrimaryTokenPrivilege`, they convert that thread token to a primary token via `DuplicateTokenEx` and execute `CreateProcessAsUserW`.

---

## Telemetry Sources for Token Manipulation

Relying on standard process creation events (Event ID 4688 or Sysmon Event ID 1) will often show legitimate execution paths (e.g., `cmd.exe` running as `SYSTEM`) without explaining *how* privilege escalation occurred. Effective detection requires telemetry at the handle, API, and privilege audit layers.

### 1. Sysmon Event ID 10: ProcessAccess

When an attacker process attempts to extract a token from an existing process (`lsass.exe`, `services.exe`, `winlogon.exe`), it must request handle rights via `OpenProcess`. 

Sysmon ID 10 logs process handle creation. The crucial field to evaluate is `GrantedAccess`.

Key access rights relevant to token manipulation include:

- `PROCESS_QUERY_INFORMATION` (`0x0400`)
- `PROCESS_QUERY_LIMITED_INFORMATION` (`0x1000`)
- `PROCESS_VM_READ` (`0x0010`)
- `PROCESS_ALL_ACCESS` (`0x1F0FFF`)

When cross-referenced with `TargetImage`, non-standard source processes requesting query access against critical system processes warrant investigation.

### 2. Windows Security Log Event ID 4673: Sensitive Privilege Use

If Auditing for Sensitive Privilege Use is enabled via Group Policy (`Audit Privilege Use -> Success/Failure`), Windows generates Event ID 4673 whenever an account attempts to exercise restricted privileges.

Critical privileges to monitor:

- `SeImpersonatePrivilege`: Required to impersonate a client after authentication (used by Potato exploits).
- `SeAssignPrimaryTokenPrivilege`: Required to assign a primary token to a new process (`CreateProcessAsUserW`).
- `SeDebugPrivilege`: Required to obtain handles to system processes running under different user contexts.
- `SeTcbPrivilege`: Acts as part of the operating system.

Event 4673 captures the caller account, process name, and the specific privilege used:

```yaml
Subject:
  Security ID:        S-1-5-20 (NT AUTHORITY\NETWORK SERVICE)
  Account Name:       NETWORK SERVICE
  Account Domain:     NT AUTHORITY

Service Request Information:
  Privilege:          SeImpersonatePrivilege
  Process Name:       C:\Users\Public\printspoofer.exe
  Process ID:         0x1a40
```

### 3. Security Event ID 4624 (Logon Type 9) & Event ID 4672

When an attacker uses `CreateProcessWithLogonW` or `LOGON32_LOGON_NEW_CREDENTIALS` (common in tools like `runas /netonly` or Cobalt Strike's `make_token`), Windows creates a logon session with **Logon Type 9 (NewCredentials)**.

- **Event ID 4624:** Shows Logon Type `9`, Process Name (the process requesting the token logon), and Logon Process Name (`Seclogo`).
- **Event ID 4672:** Logs special privileges assigned to the new logon context immediately following the 4624 event.

---

## Detection Engineering & Queries

To construct high-fidelity detection rules, we look for anomalous privilege invocations and suspicious handle requests.

### Detection 1: Non-Standard Processes Invoking Impersonation Privileges (Event ID 4673)

This Sigma rule detects processes executing outside of system directories using `SeImpersonatePrivilege` or `SeAssignPrimaryTokenPrivilege`. Legitimate services (`svchost.exe`, `MSSQLSERVER`, `IIS AppPool`) use these privileges, so environment-specific baselining is required.

```yaml
title: Suspicious Use of Impersonation Privileges
id: f4a1c5d0-9281-4e76-8b2b-5813e8fa9112
status: experimental
description: Detects non-standard binaries calling sensitive impersonation privileges.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4673
    PrivilegeList|contains:
      - 'SeImpersonatePrivilege'
      - 'SeAssignPrimaryTokenPrivilege'
  filter_legit_paths:
    ProcessName|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Windows\SysWOW64\'
      - 'C:\Program Files\'
      - 'C:\Program Files (x86)\'
  condition: selection and not filter_legit_paths
falsepositives:
  - Custom line-of-business applications installed in non-standard directories.
level: high
```

### Detection 2: Process Access Targeting High-Value Systems Processes for Token Theft (KQL)

This Kusto Query Language (KQL) query searches Microsoft Defender for Endpoint (`DeviceProcessEvents` and `DeviceEvents`) or Sysmon Event ID 10 logs for suspicious processes accessing LSASS or Winlogon to extract tokens.

```kql
// KQL: Detect Process Access requesting Query/Duplicate Access on Target Core Processes
Sysmon_EventID_10
| where TargetImage endswith @"\lsass.exe" 
   or TargetImage endswith @"\winlogon.exe" 
   or TargetImage endswith @"\services.exe"
| where GrantedAccess in ("0x1400", "0x1000", "0x0400", "0x1F0FFF")
| where not(SourceImage startswith @"C:\Windows\System32\" 
         or SourceImage startswith @"C:\Program Files\" 
         or SourceImage startswith @"C:\Program Files (x86)\")
| project TimeGenerated, Computer, SourceImage, TargetImage, GrantedAccess, SourceProcessId, TargetProcessId
```

### Detection 3: Coerced Named Pipe Impersonation via Event Tracing for Windows (ETW)

Advanced detection setups can consume Microsoft-Windows-Kernel-Process ETW telemetry to track thread context switching via `SetThreadToken`. 

If a thread in an unprivileged process (e.g., `w3wp.exe` or `sqlservr.exe`) executes `NtSetInformationThread` setting a thread token belonging to `S-1-5-18` (`NT AUTHORITY\SYSTEM`), an alert should fire immediately.

---

## Detection Gaps and Adversarial Trade-offs

While the telemetry sources above provide solid detection coverage, security teams must understand where gaps exist.

### 1. In-Process Local Token Modification (DKOM)

If an attacker achieves kernel-mode code execution (for instance, via a Bring Your Own Vulnerable Driver / BYOVD attack), they can bypass all Win32 APIs entirely. 

By performing Direct Kernel Object Manipulation (DKOM), an attacker can locate their process's `_EPROCESS` structure in kernel space, find the `Token` member pointer, and overwrite it with the pointer to the `_TOKEN` structure of `PID 4` (`SYSTEM`).

```
+--------------------------+             +--------------------------+
| Attacker _EPROCESS (PID) |             |   System _EPROCESS (4)   |
+--------------------------+             +--------------------------+
| ...                      |             | ...                      |
| Token -------------------|------\      | Token -------------------|---> [ SYSTEM TOKEN ]
+--------------------------+      |      +--------------------------+
                                  |                                            ^
                                  \--------------------------------------------/
                                         (DKOM Token Pointer Overwrite)
```

- **Telemetry Impact:** No `OpenProcess`, `DuplicateTokenEx`, or `SetThreadToken` APIs are called. User-mode API hooks and standard ETW provider events (`Kernel-Audit-API-Calls`) emit zero telemetry.
- **Mitigation:** Hypervisor-Protected Code Integrity (HVCI) and Vulnerable Driver Blocklists prevent unauthorized driver loading and raw kernel memory access.

### 2. ImpersonateNamedPipeClient Bypass of Access Audits

`ImpersonateNamedPipeClient` is a legitimate, heavily used Win32 function designed for client/server IPC architectures. 

- Calling `ImpersonateNamedPipeClient` does **not** trigger a Sysmon Event ID 10 (ProcessAccess) because no process handle is opened; identity transfer happens through the shared pipe handle.
- Windows Security Event 4673 is only emitted if **Audit Sensitive Privilege Use** is explicitly configured for *Success* audits, which many organizations disable or scope down due to event volume created by legitimate services like `svchost.exe`.

---

## Defensive Recommendations and Hardening

To effectively reduce the attack surface associated with access token manipulation, security engineers should implement the following host hardening controls:

1. **Restrict User Rights Assignment (`SeImpersonatePrivilege`):**
   - Audit system accounts assigned `SeImpersonatePrivilege` via Local Security Policy (`secpol.msc` -> *User Rights Assignment* -> *Impersonate a client after authentication*).
   - Ensure non-administrative service accounts (such as custom app pools or web application identities) do not possess this privilege unless strictly required.

2. **Enable LSA Protection (RunAsPPL):**
   - Enforce Local Security Authority (LSA) Protection to prevent non-PPL processes from opening handles to `lsass.exe` with query or read permissions.
   - Set registry key: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = dword:00000001`.

3. **Configure Detailed Auditing:**
   - Enable **Audit Privilege Use** (Success and Failure) in GPO to generate Security Event ID 4673.
   - Enable **Sysmon Event ID 10** process access auditing, explicitly monitoring target handles created against core operating system executables (`lsass.exe`, `services.exe`, `winlogon.exe`, `smss.exe`).

4. **Deploy Credential Guard:**
   - Utilize Virtualization-Based Security (VBS) to isolate LSA secrets, rendering primary token extraction ineffective even if token privileges are manipulated in user space.

---

## Operational Takeaways

Detecting access token manipulation requires moving beyond simple process creation auditing. Attackers leverage built-in Windows APIs like `DuplicateTokenEx` and `ImpersonateNamedPipeClient` to operate natively within existing process boundaries. 

By combining handle access telemetry (Sysmon Event ID 10), sensitive privilege invocation auditing (Security Event ID 4673), and baseline monitoring of local service accounts, detection engineers can spot privilege escalation vectors before attackers establish persistence or pivot deeper into the domain.
