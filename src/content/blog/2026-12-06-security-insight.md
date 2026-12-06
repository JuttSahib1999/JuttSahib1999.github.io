---
title: "Detecting LSASS Memory Dumping via Process Duplication: Telemetry, Kernel Callouts, and Detection Gaps"
description: "An in-depth technical analysis of how attackers bypass traditional handle monitoring to dump LSASS using process snapshotting and handle duplication, along with concrete detection strategies."
date: "2026-12-06"
tags: ["Cybersecurity", "Security Operations"]
category: "Cyber Security"
difficulty: "Advanced"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-06-detecting-lsass-memory-dumping-via-process-duplication-telemetry-kernel-callouts.svg"
---

Modern Endpoint Detection and Response (EDR) platforms heavily rely on kernel-level callbacks to monitor access to high-value targets, specifically `lsass.exe`. For years, simple credential dumping involved calling `OpenProcess` with high privileges like `PROCESS_ALL_ACCESS` (0x1F0FFF) or `PROCESS_VM_READ` (0x0010) followed by `MiniDumpWriteDump`. Modern defensive drivers easily intercept these attempts via kernel object callbacks (`ObRegisterCallbacks`) and strip the requested rights or alert the Security Operations Center (SOC).

To bypass these controls, adversaries shifted toward alternative handle acquisition and process cloning techniques. By abusing Windows API features such as process snapshotting (`PssCaptureSnapshot`), process reflection (`RtlCreateProcessReflection`), or handle duplication (`DuplicateHandle`), attackers can inspect LSASS memory without spawning an obvious reading handle directly against the live process.

Understanding how these techniques work under the hood is critical for detection engineers. Relying solely on default EDR rules or standard Sysmon configuration files often leaves blind spots when adversaries drop to lower-level Native APIs or duplicate handles existing in other privileged processes.

---

## Technical Mechanics: Direct Reads vs. Process Duplication

To evaluate telemetry coverage, we must first analyze how different memory dumping mechanics interact with the operating system.

### 1. Direct Handle Access and `MiniDumpWriteDump`
In the classic attack vector, an elevated process requests a handle to LSASS using `OpenProcess` or `NtOpenProcess`:

```cpp
HANDLE hProcess = OpenProcess(
    PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 
    FALSE, 
    lsassPID
);
```

When this API call executes, the kernel transitions to `NtOpenProcess`. Drivers registered with `ObRegisterCallbacks` receive a pre-operation notification (`OB_PRE_CREATE_HANDLE_INFORMATION`). The driver inspects the target image name (`lsass.exe`) and the requested access mask. If suspicious, the driver strips access flags (`DesiredAccess = DesiredAccess & ~PROCESS_VM_READ`) or terminates the calling process.

### 2. Process Snapshotting (`PssCaptureSnapshot`)
 Introduced in Windows 8.1, the Process Snapshotting API (`PssCaptureSnapshot`) allows a caller to take a snapshot of a target process's address space, handle table, and thread context. Under the hood, `PssCaptureSnapshot` invokes `RtlCreateProcessReflection` or `NtCreateProcessEx` to clone the LSASS process object in the kernel.

```text
[ Attacker Executable ] 
       │
       ├───> 1. OpenProcess(lsass.exe) with PROCESS_CREATE_PROCESS (0x0080)
       │
       ├───> 2. PssCaptureSnapshot() / RtlCreateProcessReflection()
       │        └──> Kernel creates cloned process object (LSASS Clone)
       │
       └───> 3. MiniDumpWriteDump() reads memory from the CLONE, not live LSASS
```

Because `MiniDumpWriteDump` operates against the cloned process rather than the live `lsass.exe` instance, telemetry streams monitoring memory reads directly from the primary `lsass.exe` PID will fail to generate an alert during the read phase. The detection opportunity shifts upstream to the initial process handle request (`PROCESS_CREATE_PROCESS` or `PROCESS_VM_OPERATION`) and the process creation of the reflection.

### 3. Handle Duplication (`DuplicateHandle`)
If an existing system process (such as an antivirus service, diagnostic utility, or system service) already holds an open, high-privilege handle to `lsass.exe`, an attacker with `SeDebugPrivilege` can enumerate open handle tables across all running processes using `NtQuerySystemInformation(SystemHandleInformation)`.

Once a valid LSASS handle is located inside another process:
1. The attacker opens a handle to the target *holding* process (`PROCESS_DUP_HANDLE`).
2. The attacker executes `DuplicateHandle` (which calls `NtDuplicateObject`).
3. The duplicate handle is copied into the attacker's process space, granting direct access to LSASS without triggering a new `OpenProcess` event against `lsass.exe`.

---

## Telemetry Sources and Key Artifacts

Detecting these variations requires combining user-mode logging, kernel object tracking, and Event Tracing for Windows (ETW).

### 1. Sysmon Event ID 10: ProcessAccess
Sysmon uses its kernel driver to capture process handle creation and duplication events. When configured properly, Sysmon records the `SourceImage`, `TargetImage`, `GrantedAccess`, and the user-mode call stack (`CallTrace`).

A standard Sysmon Event ID 10 log capturing handle acquisition:

```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" GUID="{57701183-45C6-423D-84DF-8273563C5706}" />
    <EventID>10</EventID>
    <Version>3</Version>
    <Level>4</Level>
    <Task>10</Task>
    <Opcode>0</Opcode>
    <TimeCreated SystemTime="2026-12-06T14:22:10.1142581Z" />
    <Execution ProcessID="3124" ThreadID="4108" />
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>WORKSTATION01.corp.internal</Computer>
  </System>
  <EventData>
    <Data Name="RuleName">LSASS Access</Data>
    <Data Name="UtcTime">2026-12-06 14:22:10.114</Data>
    <Data Name="SourceProcessGuid">{A2B3C4D5-E1F2-6789-0000-0010A9B8C7D6}</Data>
    <Data Name="SourceProcessId">5840</Data>
    <Data Name="SourceThreadId">6112</Data>
    <Data Name="SourceImage">C:\Users\Administrator\AppData\Local\Temp\dump.exe</Data>
    <Data Name="TargetProcessGuid">{A2B3C4D5-E1F2-6789-0000-001011223344}</Data>
    <Data Name="TargetProcessId">704</Data>
    <Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
    <Data Name="GrantedAccess">0x1410</Data>
    <Data Name="CallTrace">C:\Windows\SYSTEM32\ntdll.dll+9d424|C:\Windows\System32\KERNELBASE.dll+2c830|C:\Users\Administrator\AppData\Local\Temp\dump.exe+14a2</Data>
  </EventData>
</Event>
```

#### Access Mask Breakdown
When evaluating `GrantedAccess`, pay attention to specific bitmasks:
- `0x0010`: `PROCESS_VM_READ`
- `0x0020`: `PROCESS_VM_WRITE`
- `0x0040`: `PROCESS_DUP_HANDLE`
- `0x0080`: `PROCESS_CREATE_PROCESS`
- `0x0400`: `PROCESS_QUERY_INFORMATION`
- `0x1000`: `PROCESS_QUERY_LIMITED_INFORMATION`
- `0x1F0FFF`: `PROCESS_ALL_ACCESS`

Common suspicious combinations:
- `0x1410`: `PROCESS_QUERY_LIMITED_INFORMATION` | `PROCESS_QUERY_INFORMATION` | `PROCESS_VM_READ`.
- `0x0040`: Handle duplication operations targeted at processes holding existing LSASS handles.
- `0x0080` / `0x1480`: Process creation/snapshotting rights.

### 2. Windows Event Security Log: Event ID 4656 / 4663
To log handle creation natively via Windows Security Logs, a System Access Control List (SACL) must be applied to `lsass.exe`.

- **Event ID 4656**: A handle to an object was requested.
- **Event ID 4663**: An attempt was made to access an object.

Applying a SACL to the `lsass.exe` process object ensures that even if an attacker attempts to obscure their binary name, handle creation requests with specific access rights generate an audit trail in Security log streams.

### 3. Threat Intelligence ETW Provider (`Microsoft-Windows-Threat-Intelligence`)
Modern EDRs rely heavily on the ETW-TI provider, which runs directly inside the Windows kernel. Unlike user-mode ETW providers, ETW-TI cannot be unhooked or disabled by user-mode code without kernel code execution capabilities.

ETW-TI emits specific events when virtual memory is read across process boundaries:
- `KERNEL_THREATINT_TASK_READVM`: Emitted when `NtReadVirtualMemory` or `ReadProcessMemory` is executed across boundaries.
- `KERNEL_THREATINT_TASK_ALLOCVM`: Emitted on remote memory allocation.

When process reflection (`PssCaptureSnapshot`) is used, ETW-TI records the call to `NtCreateProcessEx` or `RtlCreateProcessReflection` originating from the calling process, exposing the creation of an unlinked or cloned process structure.

---

## Detection Engineering and Query Construction

Building resilient detection logic requires moving away from process name matching (`SourceImage == 'mimikatz.exe'`) and focusing on behavior, call stacks, and access masks.

### Sysmon XML Rule Baseline
To capture handle requests to LSASS, use a granular Sysmon config snippet:

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\Windows\System32\lsass.exe</TargetImage>
    </ProcessAccess>
    <ProcessAccess onmatch="exclude">
      <!-- Exclude legitimate security tooling and system processes -->
      <SourceImage condition="is">C:\Program Files\Windows Defender\MsMpEng.exe</SourceImage>
      <SourceImage condition="is">C:\Windows\System32\svchost.exe</SourceImage>
    </ProcessAccess>
  </EventFiltering>
</Sysmon>
```

### KQL Query: Identifying Suspicious Access Masks and Unbacked CallTraces
In Microsoft Sentinel or Defender for Endpoint, we can query `IdentityQueryEvents` or `DeviceEvents` (Sysmon mapped tables) to flag unusual handle access combined with call stack anomalies.

```kql
// Detection Logic: LSASS Access with Suspicious GrantedAccess or Unbacked CallTrace
Sysmon_Event_10
| where TargetImage =~ @"C:\Windows\System32\lsass.exe"
| extend GrantedAccessHex = strcat("0x", toupper(tohex(toint(GrantedAccess))))
// Filter for VM_READ, DUP_HANDLE, or CREATE_PROCESS rights
| where GrantedAccessHex has_any ("0x1410", "0x1F0FFF", "0x1010", "0x0040", "0x0080", "0x1480")
| where not(SourceImage in~ (
    @"C:\Windows\System32\svchost.exe",
    @"C:\Windows\System32\lsass.exe",
    @"C:\Windows\System32\csrss.exe",
    @"C:\Program Files\Windows Defender\MsMpEng.exe",
    @"C:\Program Files\EDRAgent\EDRService.exe"
))
// Look for call traces originating from unbacked memory (unknown modules) or unusual paths
| extend IsUnbacked = iff(CallTrace has "UNKNOWN" or not(CallTrace has_any ("ntdll.dll", "kernel32.dll", "KERNELBASE.dll")), true, false)
| project UtcTime, Computer, SourceImage, SourceProcessId, TargetImage, GrantedAccessHex, CallTrace, IsUnbacked
```

### Sigma Rule Example: Process Snapshotting via `PssCaptureSnapshot`
This Sigma rule captures processes requesting handle access to LSASS specifically with process creation/snapshot privileges (`0x0080` or `0x1480`).

```yaml
title: LSASS Process Access via Snapshotting Mask
id: e4b2c1d8-8231-4123-a12b-7f8901234567
status: experimental
description: Detects process handle requests to LSASS containing PROCESS_CREATE_PROCESS or PROCESS_VM_READ access masks, indicating possible PssCaptureSnapshot or reflection dumping.
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x0080'
      - '0x1480'
      - '0x1F0FFF'
  filter_legit:
    SourceImage|endswith:
      - '\svchost.exe'
      - '\csrss.exe'
      - '\lsass.exe'
  condition: selection and not filter_legit
falsepositives:
  - Third-party system management utilities
  - Specialized backup agents
level: high
```

---

## CallTrace Analysis: Finding API Unhooking and Direct Syscalls

Adversaries routinely bypass user-mode hooks in `ntdll.dll` by loading a fresh copy of `ntdll.dll` from disk, executing direct syscalls, or using custom shellcode. While this hides API calls from API-hooking mechanisms, it alters the `CallTrace` logged by Sysmon or ETW.

### Normal vs. Anomalous CallTraces

**Standard Legitimate CallTrace:**
```text
C:\Windows\SYSTEM32\ntdll.dll+9d424|C:\Windows\System32\KERNELBASE.dll+2c830|C:\Program Files\MyAntivirus\scanner.exe+12f4
```
Here, the call transitions predictably from the application binary (`scanner.exe`) into `KERNELBASE.dll` and finally `ntdll.dll`.

**Anomalous CallTrace (Direct Syscall Execution):**
```text
C:\Windows\SYSTEM32\ntdll.dll+9d424|C:\Users\Public\malware.exe+41a0
```
Notice the missing `KERNELBASE.dll` or `kernel32.dll` layer. The application invoked the system call directly without passing through high-level Win32 APIs.

**Anomalous CallTrace (Unbacked Memory / Reflective DLL Loading):**
```text
UNKNOWN(00007FF8A12B1050)|UNKNOWN(00007FF8A12B3420)|C:\Windows\SYSTEM32\ntdll.dll+9d424
```
The caller module is listed as `UNKNOWN`. This indicates code running out of dynamically allocated executable memory (`VirtualAlloc`) that is not backed by a valid binary on disk—a primary indicator of shellcode or reflectively loaded payloads.

---

## Telemetry Gaps and Evasion Tactics

Even robust telemetry pipelines have structural limitations that defensive engineers must account for.

### 1. Handle Duplication Telemetry Blind Spots
When an attacker calls `DuplicateHandle` targeting another process (e.g., `svchost.exe`), Sysmon logs a `ProcessAccess` event where `TargetImage` is `svchost.exe`, not `lsass.exe`. If your detection rules only trigger on `TargetImage == 'lsass.exe'`, the duplication action goes completely unnoticed until the handle is subsequently used.

**Mitigation:** Detection logic must monitor handle duplication requests (`GrantedAccess == 0x0040`) against elevated system utilities that historically hold LSASS handles (such as `svchost.exe` instances hosting remote desktop services or diagnostic services).

### 2. User-Mode ETW Tampering
User-mode ETW providers (like `Microsoft-Windows-Threat-Intelligence` client components or custom telemetry agents) can be disabled in memory by patching `EtwEventWrite` inside `ntdll.dll`. 

**Mitigation:** Rely primarily on kernel-derived events (Sysmon's driver, kernel audit policies, and ETW-TI events served by the kernel driver) which cannot be neutralized via user-mode memory modifications.

### 3. Native API / Undocumented API Usage
Tools like `Outflank-LSASS` use direct calls to `NtCreateProcessEx` or `RtlCreateProcessReflection` to construct an unlinked clone process object. This bypasses high-level API hooks attached to `MiniDumpWriteDump` or `PssCaptureSnapshot`.

**Mitigation:** Focus detection on the creation of short-lived processes whose image name is `lsass.exe`, but whose parent process is *not* `wininit.exe`. In Windows, `wininit.exe` should be the sole parent process of the real `lsass.exe`.

---

## Defensive Recommendations and Hardening

To effectively eliminate or detect LSASS memory extraction attempts:

1. **Enable LSA Protection (RunAsPPL):**
   Configure LSASS to run as a Protected Process Light (PPL). This prevents non-protected processes—even those running as `NT AUTHORITY\SYSTEM` with `SeDebugPrivilege`—from acquiring handle access with `PROCESS_VM_READ` or `PROCESS_DUP_HANDLE` rights.
   
   - Registry Path: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
   - Value Name: `RunAsPPL` (DWORD = `1` or `2` for audit mode)

   *Note:* PPL can still be bypassed by attackers capable of loading unsigned code into the kernel via vulnerable drivers (BYOVD - Bring Your Own Vulnerable Driver). Kernel driver blocklists must be enforced alongside PPL.

2. **Implement Windows Defender Credential Guard:**
   Credential Guard leverages Virtualization-based Security (VBS) to isolate NTLM password hashes, Kerberos TGTs, and domain credentials in a virtualized container (`LsaIso.exe`) inaccessible to the standard OS kernel.

3. **Deploy Strict Handle Auditing SACLs:**
   Configure audit policies to capture object access on `lsass.exe` directly via Windows Event ID 4656/4663, logging any process requesting `PROCESS_VM_READ` (0x0010) or `PROCESS_CREATE_PROCESS` (0x0080).

4. **Correlate Handle Creation with Short-Lived Process Lifespans:**
   Automate SIEM alerts for any process that opens an LSASS handle and subsequently terminates within 5 seconds while generating outbound file writes (potential `.dmp` artifact creation in `%TEMP%` or public folders).

---

## Operational Summary

Detecting modern LSASS dumping techniques requires shifting focus from simple executable signatures to behavioral access patterns, call stack integrity, and process lineage. While techniques like process snapshotting and handle duplication evade basic API-level blocks, they leave distinct signals in telemetry streams: unusual access mask bitfields, direct kernel calls lacking Win32 API wrappers, and unbacked memory addresses in process call traces. By combining granular Sysmon configs, kernel ETW-TI streams, and rigid SACLs, security teams can maintain strong visibility across the entire attack surface.
