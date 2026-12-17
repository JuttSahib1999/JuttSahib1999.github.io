---
title: "Detecting Indirect Syscalls: Telemetry Gaps, ETW-TI, and Call Stack Analysis"
description: "An operational deep dive into how offensive tools bypass userland EDR hooks using indirect syscalls, and how defenders detect them using ETW-TI, kernel callouts, and call stack unwinding."
date: "2026-12-17"
tags: ["Cybersecurity", "Detection Engineering", "Endpoint Security", "Threat Hunting"]
category: "Cyber Security"
difficulty: "Expert"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-17-detecting-indirect-syscalls-telemetry-gaps-etw-ti-and-call-stack-analysis.svg"
---

Endpoint Detection and Response (EDR) platforms have relied heavily on userland API hooking to gain visibility into process execution. By patching the entry points of critical Windows Native API functions in `ntdll.dll` (such as `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, or `NtCreateThreadEx`) with an inline jump (`JMP`) instruction, security agents intercept function calls before execution transitions to kernel mode.

Offensive security tools quickly adapted. Early evasion techniques relied on **direct syscalls**—manually constructing the assembly stub for a System Service Number (SSN) and executing the `syscall` instruction directly from unbacked memory (heap or private allocations). However, direct syscalls created an obvious telemetry anomaly: the `syscall` instruction originated from executable memory not backed by a disk image (`ntdll.dll`). Modern Endpoint Detection and Response platforms leveraging Kernel Callouts and Event Tracing for Windows Threat Intelligence (ETW-TI) easily flag this pattern.

To bypass kernel-level origin checks, adversary frameworks shifted to **indirect syscalls**. This article breaks down how indirect syscalls function, why userland hooks fail to observe them, how ETW-TI captures execution artifacts, and how detection engineers can build robust detections using call stack unwinding and memory telemetry.

---

## Direct vs. Indirect Syscalls: Assembly Mechanics

To understand how detection strategies apply, we must contrast how standard API calls, direct syscalls, and indirect syscalls interact with userland hooks and CPU registers on x86-64 architecture.

### Standard Execution Flow (Hooked)

When a process calls `VirtualAllocEx`, the call flows down the API stack:

`Kernel32.dll!VirtualAllocEx` $\rightarrow$ `KernelBase.dll!VirtualAllocEx` $\rightarrow$ `ntdll.dll!NtAllocateVirtualMemory`

In a system monitored by a userland EDR, `ntdll.dll!NtAllocateVirtualMemory` begins with an inline patch:

```assembly
; Hooked ntdll.dll!NtAllocateVirtualMemory
e9 12 34 56 78    jmp    0x7fff12345678 ; Jump to EDR sensor DLL (e.g., edr_hook.dll)
4c 8b d1          mov    r10, rcx
b8 18 00 00 00    mov    eax, 0x18      ; SSN for NtAllocateVirtualMemory
```

The EDR DLL inspects the arguments, stack trace, and calling context. If deemed non-malicious, execution returns to the original instructions and issues the transition to kernel space:

```assembly
syscall
ret
```

### Direct Syscalls

Direct syscall stubs bypass the EDR's inline `JMP` entirely by re-implementing the native API stub inside the payload's memory space:

```assembly
; Custom stub inside unbacked RWX memory allocation
mov    r10, rcx
mov    eax, 0x18      ; Dynamically resolved SSN
syscall               ; Executed inside unbacked memory
ret
```

**The EDR Defeating Vector:** The inline userland hook is skipped.  
**The Defender Opportunity:** The kernel observes the transition via CPU registers. The instruction pointer (`RIP`) executing `syscall` resides in private, unbacked memory—a signature indicator of direct syscall execution.

### Indirect Syscalls

Indirect syscalls resolve the `RIP` anomaly by executing the `syscall` instruction *inside* `ntdll.dll`'s legitimate code section (`.text`). 

The payload dynamically reads `ntdll.dll` from disk or parses the export address table (EAT) in memory to extract the valid SSN. It then locates a valid `syscall; ret` byte sequence (`0F 05 C3`) within `ntdll.dll`.

```assembly
; Custom stub inside payload
mov    r10, rcx
mov    eax, 0x18               ; Dynamically resolved SSN
jmp    qword ptr [syscall_ptr] ; Jump to byte offset of 'syscall' inside ntdll.dll
```

When the CPU executes `syscall`, the instruction pointer `RIP` points to memory inside `ntdll.dll`. The kernel sees a legitimate memory region executing the transition.

```
+-------------------------------------------------------------------+
| Payload Memory (Unbacked / Private)                              |
|                                                                   |
|  1. Setup registers (r10, eax = SSN)                              |
|  2. JMP to ntdll.dll!NtAllocateVirtualMemory + offset             |
+-------------------------------------------------------------------+
                                 |
                                 v
+-------------------------------------------------------------------+
| ntdll.dll (.text section - Image Memory)                          |
|                                                                   |
|  [Hook skipped at function entry]                                 |
|  ...                                                              |
|  offset: syscall  <-- Execution transfers here; kernel reads RIP  |
|          ret                                                      |
+-------------------------------------------------------------------+
```

---

## The Telemetry Disconnect

Traditional detection mechanisms fail at specific boundaries when confronting indirect syscalls.

1. **Userland Hook Suppression:** Because the payload jumps directly to the `syscall` instruction (or past the EDR's prologue patch), hook callbacks are never triggered. Any rule expecting telemetry from userland DLL injection will observe complete silence.
2. **Process and Command Line Event Logs:** Event ID 4688 or Sysmon Event ID 1 provide zero insight into internal process execution mechanics or memory manipulation.
3. **Kernel Driver ObRegisterCallbacks:** `ObRegisterCallbacks` intercepts handle creation (`Process` or `Thread`). While it observes process handle access (e.g., calling `NtOpenProcess`), it does not observe direct memory allocations (`NtAllocateVirtualMemory`) or protection changes (`NtProtectVirtualMemory`) triggered within an existing process context unless paired with ETW-TI.

---

## Detection Vector 1: ETW-TI (Microsoft-Windows-Threat-Intelligence)

ETW-TI is a kernel-level tracing provider (`{A68CA8B7-004F-D7B6-A529-8618E5B56F35}`) implemented directly inside the Windows kernel (`ntoskrnl.exe`). When native API execution transitions into kernel mode, functions like `NtProtectVirtualMemory` hit internal tracing functions (such as `EtwTiLogProtectVirtualMemory`).

Because this telemetry is emitted from kernel mode *after* the `syscall` instruction executes, userland hook evasion techniques cannot suppress it.

### Relevant ETW-TI Events

| Event ID | Name | Key Monitored API |
| :--- | :--- | :--- |
| **1** | `ALLOCVM_LOCAL` / `REMOTE` | `NtAllocateVirtualMemory` |
| **2** | `PROTECTVM_LOCAL` / `REMOTE` | `NtProtectVirtualMemory` |
| **5** | `CREATETHREADEX_LOCAL` / `REMOTE` | `NtCreateThreadEx` |
| **6** | `SUSPEND_THREAD` | `NtSuspendThread` |
| **11** | `READVM_LOCAL` / `REMOTE` | `NtReadVirtualMemory` |
| **12** | `WRITEVM_LOCAL` / `REMOTE` | `NtWriteVirtualMemory` |

### Analyzing the Kernel Call Stack

While ETW-TI confirms that an allocation or memory protection change occurred, identifying *indirect syscall execution* requires inspecting the **kernel call stack** attached to the event.

When a legitimate API call executes, the call stack follows a structured sequence down to `ntdll.dll`:

```
0x00007ffc89123450 : KernelBase.dll!VirtualAllocEx + 0x40
0x00007ffc8b567890 : ntdll.dll!NtAllocateVirtualMemory + 0x14
0x00007ffc8b500000 : ntdll.dll!LdrInitializeThunk + 0x20
```

When an **indirect syscall** executes, the top of the user stack points to `ntdll.dll`, but the frame immediately preceding it belongs to an unbacked or unexpected memory region, completely bypassing `KernelBase.dll` and the entry point of `ntdll.dll`:

```
0x0000021b4a1f1050 : UNBACKED_MEMORY (0x021b4a1f0000) + 0x50  <-- Payload execution
0x00007ffc8b5678a4 : ntdll.dll!NtAllocateVirtualMemory + 0x14 <-- Jump target (syscall instruction)
```

---

## Detection Vector 2: Call Stack Unwinding & Stack Walking

Threat hunters and detection engineers must evaluate call stack traces provided by EDR sensors, Event Tracing for Windows (ETW), or kernel callouts.

### Identifying Abnormal Stack Frames

When inspecting thread call stacks for sensitive APIs (`NtCreateThreadEx`, `NtWriteVirtualMemory`, `NtProtectVirtualMemory`), look for three specific structural anomalies:

1. **Missing Intermediate Frames:** Legitimate userland execution flows from high-level APIs down to native stubs. An indirect syscall skips `KernelBase.dll` or `kernel32.dll` entirely.
2. **Return Address Mismatch:** The return address on the stack points to an instruction immediately following a `syscall` inside `ntdll.dll`, but the frame *calling* that location is mapped to private/unbacked executable memory (`MEM_COMMIT` with `PAGE_EXECUTE_READWRITE` or `PAGE_EXECUTE_READ`).
3. **Execution at Non-Standard Offsets:** Direct invocation of an offset within `ntdll.dll` (jumping straight to `syscall; ret`) instead of starting at the exported symbol offset.

### Call Stack Spoofing and Synthetic Frames

Advanced evasion techniques attempt to clean up or synthesize the call stack prior to executing an indirect syscall (e.g., using synthetic frame creation, thread pool stack spoofing, or frame overwriting).

When attackers synthesize stack frames to mimic a legitimate trace, detection strategies must shift to evaluating frame validity via stack unwinding rules:

- **Unwound Register Verification:** Verify whether the frame pointers (`RBP`) and stack pointers (`RSP`) correspond to valid stack memory limits defined in the Thread Environment Block (TEB) (`StackBase` and `StackLimit`).
- **Prolog/Epilog Compliance:** Real compiler-generated frames adhere to precise unwind codes in the executable's `.pdata` section. Synthetic frames constructed on the fly often contain broken unwind info or misaligned frames during stack unwinding (`RtlVirtualUnwind`).

---

## Detection Vector 3: Memory Artifacts and Heuristics

Because indirect syscall implementations must map dynamic allocation strategies to memory, secondary artifacts emerge during runtime scanning.

### 1. Modified Memory Permissions (`PAGE_EXECUTE_READWRITE`)

Tools implementing dynamic SSN extraction (e.g., Tartarus' Gate, Halo's Gate) often read `ntdll.dll` from disk or inspect in-memory bytes to dynamically resolve SSNs if an EDR has hooked the stub.

If malware attempts to unhook `ntdll.dll` by overwriting the hooked memory section with clean bytes, it must invoke `NtProtectVirtualMemory` to convert `.text` from `PAGE_EXECUTE_READ` to `PAGE_EXECUTE_READWRITE`.

Detecting `PAGE_EXECUTE_READWRITE` transitions on image-backed sections (specifically `ntdll.dll`) provides high-fidelity alerts:

```sql
// KQL Example: Detecting Protection Modification on ntdll.dll
TargetProcessMemory
| where ActionType == "MemoryProtectionChanged"
| where TargetImageEndingWith == "ntdll.dll"
| where NewAccessProtection == "PAGE_EXECUTE_READWRITE"
| project Timestamp, ProcessId, TargetProcessId, RequestingProcessId
```

### 2. YARA Rule: Scanning for Indirect Syscall Patterns

While memory layout scanning can be resource-intensive, hunting for indirect syscall stubs in memory allocations (`MEM_PRIVATE`) can identify custom loaders.

The following YARA rule flags unbacked executable memory regions containing assembly sequences designed to move an arbitrary SSN into `EAX` followed by an indirect jump:

```yara
rule Hunt_Indirect_Syscall_Stub {
    meta:
        description = "Detects generic indirect syscall assembly stubs in memory"
        author = "Abdul Muqeet Tabraiz"
        date = "2026-12-17"
        severity = "High"
    strings:
        // Pattern: mov r10, rcx; mov eax, <SSN>; jmp/call <register or memory offset>
        // 4C 8B D1 : mov r10, rcx
        // B8 ?? ?? 00 00 : mov eax, SSN
        $stub_x64 = { 4C 8B D1 B8 [4] ( FF | E4 | EB ) }
        
        // Pattern: Direct jump to ntdll syscall instruction
        // 0F 05 : syscall
        // C3    : ret
        $syscall_ret = { 0F 05 C3 }
    condition:
        uint16(0) != 0x5A4D // Not an MZ/PE header (looking inside private allocations)
        and $stub_x64
        and $syscall_ret
}
```

---

## Engineering Practical Detection Rules

Building production-ready detections requires combining ETW-TI telemetry with stack-trace evaluation engines (such as modern EDR rule engines or custom kernel drivers).

### Operational Detection Logic: ETW-TI Call Stack Anomaly

The following pseudo-detection logic models how an engine should inspect `ALLOCVM` or `CREATETHREADEX` events using ETW-TI stack traces:

```python
def evaluate_etw_ti_event(event):
    # Filter for sensitive Kernel ETW-TI operations
    if event.Header.ID not in [1, 2, 5, 12]:  # AllocVM, ProtectVM, CreateThread, WriteVM
        return False

    call_stack = event.StackTrace
    if not call_stack or len(call_stack) < 2:
        return False

    top_frame = call_stack[0]     # Frame initiating kernel transition
    caller_frame = call_stack[1]  # Calling frame

    # 1. Verify if the execution transition occurred inside ntdll.dll
    if not top_frame.ModuleName.endswith("ntdll.dll"):
        return False

    # 2. Check if the caller frame comes from unbacked (private) executable memory
    if caller_frame.IsUnbacked and caller_frame.IsExecutable:
        return True  # High-confidence indirect syscall detection

    # 3. Check for stack skipping (ntdll.dll call direct from payload without KernelBase)
    module_chain = [frame.ModuleName for frame in call_stack]
    if "KernelBase.dll" not in module_chain and "kernel32.dll" not in module_chain:
        if caller_frame.ModuleName != "ntdll.dll":
            return True  # Suspicious missing API wrapper layers

    return False
```

---

## Trade-offs, Limitations, and Edge Cases

Detection engineering is defined by managing false positives and telemetry costs. Implementing indirect syscall detection at scale presents specific challenges:

### 1. Performance Overhead of ETW-TI Processing
ETW-TI emits massive event volumes—especially `ALLOCVM_LOCAL` and `READVM_LOCAL`. Processing stack traces for every memory allocation across thousands of endpoints can induce high CPU utilization.
*Mitigation:* Apply ETW-TI stack evaluation conditionally. Focus stack inspection on high-risk APIs (`NtCreateThreadEx`, `NtWriteVirtualMemory`, `NtProtectVirtualMemory`) or processes running out of non-standard locations (`AppData`, `Temp`).

### 2. Legitimate Unbacked Execution (JIT Compilers and Browsers)
Browsers (Chrome, Edge), Java Virtual Machines (JVMs), and .NET Just-In-Time (JIT) compilers dynamically generate executable code in private (`MEM_COMMIT`) memory allocations. These legitimate engines regularly issue calls from unbacked memory.
*Mitigation:* Maintain strict signer and binary validation rules for legitimate JIT engines. Baseline normal JIT behavior and build exceptions based on process lineage (e.g., `java.exe`, `chrome.exe`) while ensuring non-standard binaries executing out of user-writable paths do not inherit those exceptions.

### 3. Hypervisors and Security Software
Certain security products, anti-cheat drivers, and virtualization layers issue custom native API wrappers that intentionally skip higher-level Win32 APIs.
*Mitigation:* Perform vendor baseline profiling prior to deploying strict stack-unwinding block rules in production environments.

---

## Conclusion

Indirect syscalls successfully bypass traditional userland EDR hooks by jumping directly to legitimate instruction offsets inside `ntdll.dll`. However, they do not make offensive execution invisible.

By moving detection strategies up the telemetry stack—leveraging **kernel-level ETW-TI events**, enforcing **call stack unwinding checks**, and hunting for **unbacked memory callers**—defenders can reliably identify indirect syscall execution regardless of userland hook evasion. Operational resilience requires shifting away from brittle API hook reliance and grounding detection pipelines in immutable kernel telemetry.
