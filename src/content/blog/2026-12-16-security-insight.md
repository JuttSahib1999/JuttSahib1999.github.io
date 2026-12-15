---
title: "Detecting User-Mode ETW Patching: Telemetry, Memory Inspection, and Kernel Visibility"
description: "An in-depth analysis of user-mode Event Tracing for Windows (ETW) patching mechanics, how threat actors blind userland endpoint telemetry, and practical engineering strategies for memory-based and kernel-level detection."
date: "2026-12-16"
tags: ["Detection Engineering", "Endpoint Security", "Windows Internals", "Threat Hunting"]
category: "Cyber Security"
difficulty: "Advanced"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-16-detecting-user-mode-etw-patching-telemetry-memory-inspection-and-kernel-visibili.svg"
---

Security tooling on modern Windows endpoints relies heavily on Event Tracing for Windows (ETW) to observe application activity. Runtime environments like the .NET Common Language Runtime (CLR), PowerShell host processes, and security products use user-mode ETW providers to stream telemetry about assembly loads, reflection, dynamic code execution, and inter-process interactions.

Because user-mode ETW telemetry originates within the process space of the targeted application, it shares a fundamental security boundary with any code executing inside that process. If an attacker gains arbitrary code execution—via malicious macro execution, unmanaged DLL injection, or shellcode execution—they can modify the memory space of their own process to corrupt the user-mode ETW instrumentation functions.

Understanding how adversaries patch `ntdll!EtwEventWrite` and how to build robust detections around this technique requires examining the underlying Win32 API mechanics, inspecting process memory anomalies, and leveraging kernel-level telemetry providers.

---

## The Architecture of User-Mode ETW

To understand why user-mode ETW is vulnerable to in-process tampering, we have to look at how user-mode events travel from an application to a trace session.

When an application or runtime environment (such as `clr.dll`) wants to log an event:

1. The runtime calls exported functions within `ntdll.dll`, primarily `EtwEventWrite`, `EtwEventWriteFull`, or `EtwEventWriteNoReg`.
2. `ntdll.dll` checks if the provider registration handle is active and enabled for the specified trace session.
3. If active, `ntdll.dll` constructs the event structure and executes an internal system call or writes the trace data into shared memory buffers maintained by the ETW subsystem.

```
[ Unmanaged Process Space ]
+-------------------------------------------------------+
|  Application Logic (.NET / PowerShell / Custom C2)   |
|                          |                            |
|                          v                            |
|                 ntdll!EtwEventWrite                   |
+--------------------------|----------------------------+
                           | User/Kernel Boundary
                           v
              [ Kernel ETW Subsystem ]
                           |
                           v
              [ Security Log / EDR Agent ]
```

Because `ntdll.dll` is mapped into the Virtual Address Space (VAS) of every user-mode process, the instructions executing `EtwEventWrite` reside in memory that the process itself owns. Even under standard unprivileged user permissions, a thread operating within the process can alter its own memory access permissions and modify the executable code of `ntdll.dll`.

---

## How Adversaries Patch `EtwEventWrite`

Patching user-mode ETW is straightforward from an offensive engineering perspective. The goal is simple: cause `ntdll!EtwEventWrite` to return cleanly (indicating success) immediately upon being called, before any event payload processing occurs.

### The Mechanism

An adversary's in-process loader or shellcode typically executes the following sequence:

1. **Locate the Target Function:** Obtain a handle to `ntdll.dll` via `GetModuleHandleA` and resolve the export address of `EtwEventWrite` using `GetProcAddress`.

2. **Modify Memory Protection:** Executable pages in `ntdll.dll` are mapped with `PAGE_EXECUTE_READ` permissions by default. The process calls `VirtualProtect` to change the protection of the target memory page to `PAGE_EXECUTE_READWRITE` (`0x40`).

3. **Overwrite the Function Instructions:** Write byte sequences to the target address that execute an early return. Common opcodes include:

   * **x64 Return Immediately:** `0xC3` (`ret`)
   * **x64 Return Success (`NTSTATUS 0`):** `48 31 C0 C3` (`xor rax, rax; ret`)
   * **x86 Return Success:** `31 C0 C2 14 00` (`xor eax, eax; ret 0x14`)

4. **Restore Memory Protection:** Call `VirtualProtect` again to set the page permissions back to `PAGE_EXECUTE_READ` or `PAGE_EXECUTE_WRITECOPY` to reduce obvious visual indicators in basic memory queries.

Here is a simplified C implementation demonstrating self-patching:

```c
#include <windows.h>
#include <stdio.h>

BOOL DisableUserModeETW() {
    // 1. Obtain module and function address
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return FALSE;

    void* pEtwEventWrite = (void*)GetProcAddress(hNtdll, "EtwEventWrite");
    if (!pEtwEventWrite) return FALSE;

    // 2. Patch bytes: x64 "xor rax, rax; ret"
    unsigned char patch[] = { 0x48, 0x31, 0xC0, 0xC3 };
    DWORD oldProtect = 0;
    DWORD tempProtect = 0;

    // 3. Change permissions to PAGE_EXECUTE_READWRITE
    if (!VirtualProtect(pEtwEventWrite, sizeof(patch), PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return FALSE;
    }

    // 4. Overwrite original bytes
    memcpy(pEtwEventWrite, patch, sizeof(patch));

    // 5. Restore original permissions
    VirtualProtect(pEtwEventWrite, sizeof(patch), oldProtect, &tempProtect);

    return TRUE;
}
```

Once this function runs, subsequent calls within that process to log .NET CLR events (`Microsoft-Windows-DotNETRuntime`), AMSI logs, or security agent userland events originating from `EtwEventWrite` silently fail. The consumer receives zero events from this process context, effectively rendering user-mode security instrumentation blind.

---

## Telemetry Blind Spots and Operational Impact

The core challenge for security operations centers (SOCs) and detection engineers is that **silence does not generate a standard event log**. 

When an adversary patches `EtwEventWrite` inside `powershell.exe`, standard event streams like:

* `Microsoft-Windows-PowerShell/Operational` (Event ID 4104 - Script Block Logging)
* `Microsoft-Windows-DotNETRuntime` (Event ID 11/12 - Assembly Load Events)

simply stop firing for that process instance. If your detection logic depends entirely on standard ETW-backed log ingestion, an attacker operating with patched ETW generates zero behavioral events after the patch is applied.

Relying solely on user-mode ETW for primary detection leaves a massive operational blind spot. Detection engineering strategies must look at **how the patch is applied** rather than expecting the patched telemetry source to alert on itself.

---

## Detection Strategies

Engineers can use three primary detection vectors to identify ETW patching: memory protection telemetry via Kernel ETW (ETW-TI), in-memory process scanning, and event volume anomaly tracking.

### 1. Telemetry via ETW-TI (Threat Intelligence Provider)

Unlike user-mode ETW providers, the `Microsoft-Windows-Threat-Intelligence` (ETW-TI) provider operates within the Windows kernel (`ntoskrnl.exe`). A user-mode process cannot patch or modify kernel memory without a kernel-level vulnerability (e.g., vulnerable driver exploitation).

ETW-TI emits telemetry when processes call critical memory protection functions on executable memory spaces. Specifically, `KERNEL_THREATINT_VIRTUAL_ALLOC` and `KERNEL_THREATINT_VIRTUAL_PROTECT` log when permissions are altered.

When a process changes the protection of `ntdll.dll` code pages from `PAGE_EXECUTE_READ` to `PAGE_EXECUTE_READWRITE`, ETW-TI logs the event regardless of what user-mode patches are applied.

#### Filtering Strategy for ETW-TI Events

Look for virtual memory protection calls where:

* **Target Process:** Matches high-risk targets (`powershell.exe`, `wscript.exe`, `cscript.exe`, `csc.exe`, `rundll32.exe`, or unmanaged binaries loading CLR).
* **Target Address Range:** Resolves to the base address range of `ntdll.dll` mapped in that process.
* **New Protection State:** `PAGE_EXECUTE_READWRITE` (`0x40`) or `PAGE_READWRITE` (`0x04`).

#### Example Detection Query (KQL / Microsoft Defender for Endpoint)

If your EDR vendor surfaces ETW-TI kernel memory events (e.g., via `DeviceEvents` in MDE):

```kql
DeviceEvents
| where ActionType in ("VirtualProtectRemote", "VirtualProtectCall", "MemoryProtectionChanged")
| extend TargetModuleName = tostring(Fields.TargetModuleName)
| extend NewAccessProtection = tostring(Fields.NewAccessProtection)
| where TargetModuleName =~ "ntdll.dll"
| where NewAccessProtection in ("PAGE_EXECUTE_READWRITE", "PAGE_READWRITE")
| project Timestamp, DeviceName, ActionType, InitiatingProcessFileName, InitiatingProcessId, TargetModuleName, NewAccessProtection
```

---

### 2. Scanning Memory Integrity (YARA & PE-Sieve)

Because memory patching alters the executable code segment (`.text`) of `ntdll.dll` in memory, the memory version of the module no longer matches the clean binary on disk. 

Scanning process memory using tools like PE-Sieve, Volatility, or custom YARA scanning components embedded in EDR agents can spot these deviations.

#### Target Byte Patterns

The standard function prologue for `ntdll!EtwEventWrite` on x64 Windows systems typically begins with:

```assembly
mov r10, rcx
mov eax, <syscall_number>
```
*(Note: While `EtwEventWrite` isn't always a direct syscall, its prologue in modern `ntdll.dll` releases relies on standard stack setup instructions such as `mov [rsp+10h], rbx` or `sub rsp, ...`).*

If memory inspection reveals that the export header of `EtwEventWrite` begins immediately with `0xC3` or `0x48 0x31 0xC0 0xC3`, the function has been altered.

#### YARA Rule for In-Memory Scan

This rule targets process memory mapped from `ntdll.dll` looking for common patch signatures at `EtwEventWrite`:

```yara
rule Win_ETW_Patching_In_Memory {
    meta:
        description = "Detects modified ntdll!EtwEventWrite function prologue in process memory"
        author = "Abdul Muqeet Tabraiz"
        date = "2026-12-16"
        score = 80
    strings:
        // Pattern 1: x64 "xor rax, rax; ret" -> 48 31 C0 C3
        $patch_x64_xor = { 48 31 C0 C3 }

        // Pattern 2: x64 immediate ret -> C3
        $patch_x64_ret = { C3 }

        // Pattern 3: x86 "xor eax, eax; ret 0x14" -> 31 C0 C2 14 00
        $patch_x86_xor = { 31 C0 C2 14 00 }

    condition:
        // Match condition intended for scanning mapped ntdll.dll memory ranges
        uint16(0) == 0x5A4D and
        any of ($patch_x64_xor, $patch_x86_xor) at entrypoint
}
```

*Note: In production detection engineering, avoid matching on a single bare `0xC3` byte (`$patch_x64_ret`) across full process memory due to high false positive rates. Precision scanning requires resolving the `EtwEventWrite` function address first, then evaluating the initial 4 to 8 bytes at that offset.*

---

### 3. Monitoring Remote Memory Manipulation (Sysmon Event ID 10)

While self-patching occurs within the process's own memory thread, many C2 frameworks inject shellcode into a secondary process (e.g., target `spoolsv.exe` or `notepad.exe`) and patch ETW in the remote process before executing payload threads.

Remote patching requires opening a handle to the target process with rights to write to memory (`PROCESS_VM_OPERATION` | `PROCESS_VM_WRITE`).

#### Telemetry: Sysmon Event ID 10 (ProcessAccess)

Sysmon Event ID 10 logs process access events. We can engineer detection logic around processes requesting write access to non-standard target processes.

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="ETW Patching Remote Access" groupRelation="or">
      <ProcessAccess onmatch="include">
        <!-- Target granting VirtualMemoryWrite capabilities -->
        <GrantedAccess filter="contains">0x0020</GrantedAccess> 
        <GrantedAccess filter="contains">0x0008</GrantedAccess>
      </ProcessAccess>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

#### Sigma Detection Logic

```yaml
title: Suspicious Remote Process Access with Memory Modification Rights
id: a18c2f10-67bc-4d89-9a10-746a512d9101
status: experimental
description: Identifies processes opening handles to target processes with rights allowing memory modification, often preceding remote ETW/AMSI patching.
author: Abdul Muqeet Tabraiz
date: 2026-12-16
tags:
    - attack.defense_evasion
    - attack.t1562.001
logsource:
    category: process_access
    product: windows
detection:
    selection:
        GrantedAccess|contains:
            - '0x20'   # PROCESS_VM_WRITE
            - '0x8'    # PROCESS_VM_OPERATION
    filter_legit:
        SourceImage|endswith:
            - '\lsass.exe'
            - '\csrss.exe'
            - '\MsMpEng.exe'
    condition: selection and not filter_legit
falsepositives:
    - Standard software installers and debuggers.
level: medium
```

---

## Technical Limitations and Defensive Considerations

When building detections around ETW patching, defenders must account for several technical trade-offs:

1. **Self-Patching vs Remote Patching:** ProcessAccess (Sysmon Event ID 10) **will not** trigger when a process patches its own memory space. A malicious script executing inside `powershell.exe` calling `VirtualProtect` on its own module base operates without calling `OpenProcess`. Kernel ETW-TI or memory scanning is mandatory to catch self-patching.

2. **Performance Considerations with Memory Scanning:** Scanning userland memory continuously across thousands of processes generates significant CPU overhead. Defensive tools typically run memory verification selectively—such as upon thread creation events (`CreateRemoteThread`), during process startup, or when abnormal execution patterns are observed.

3. **User-Mode Hook Invalidation:** Security products that rely on hooking `ntdll.dll` in user space face the exact same trust-boundary problem as user-mode ETW. If an adversary patches user-mode hooks, the security agent loses visibility. Security tooling must rely on hypervisor-enforced telemetry, kernel drivers (via `ObRegisterCallbacks` and `PsSetCreateProcessNotifyRoutine`), or kernel ETW-TI.

4. **Hardware-Enforced Protections:** Windows implementations utilizing Control Flow Guard (CFG) or Hardware-Enforced Stack Protection (Intel CET) make arbitrary code modifications harder, but unmanaged self-patching via legitimate Win32 API calls (`VirtualProtect`) can still succeed if the calling code operates within legitimate control flow bounds.

---

## Defensive Engineering Checklist

To secure endpoint logging against ETW tampering techniques:

* **Ensure Kernel-Level Telemetry is Active:** Rely on EDR platforms that use kernel drivers and ETW-TI (`Microsoft-Windows-Threat-Intelligence`) rather than relying exclusively on user-mode event trace consumers.
* **Alert on Suspicious `VirtualProtect` Calls:** Create telemetry rules flagging execution transitions of `ntdll.dll` memory pages to `PAGE_EXECUTE_READWRITE`.
* **Correlate Event Dropping Anomaly Metrics:** Monitor for processes that historically output high-volume `.NET` or script block logs that suddenly drop to zero events while remaining active.
* **Implement Memory Integrity Scans:** Configure EDR components or periodic scanning utilities (e.g., PE-Sieve) to validate mapped image headers against disk binaries.

---

## Conclusion

User-mode ETW patching highlights a fundamental reality of endpoint security: code executing within a user-mode process controls its own address space. Expecting user-mode instrumentation to reliably report on an adversary that has already achieved code execution within that same context creates an inherent security risk.

Defenders must shift critical detection capabilities to boundaries the attacker cannot modify from unprivileged user space. By combining kernel-level ETW-TI telemetry, robust process-access monitoring, and targeted memory verification scans, detection engineers can spot ETW tampering reliably before adversaries blind the rest of the operational stack.
