---
title: "Detecting Call Stack Spoofing: Unbacked Memory, Stack Unwinding, and Telemetry Gaps"
description: "An in-depth analysis of user-mode call stack spoofing, how evasion frameworks manipulate stack unwinding telemetry, and practical detection strategies for defenders."
date: "2026-12-16"
tags: ["Detection Engineering", "Endpoint Evasion", "Threat Hunting", "Windows Internals"]
category: "Cyber Security"
difficulty: "Advanced"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-16-detecting-call-stack-spoofing-unbacked-memory-stack-unwinding-and-telemetry-gaps.svg"
---

Modern endpoint security relies heavily on contextual telemetry to determine whether an action is benign or malicious. When a process attempts to open a handle to `lsass.exe`, inject shellcode into a remote process, or execute a sensitive system call, EDRs do not simply look at *what* requested the action—they inspect *how* the execution flow reached that point.

The primary mechanism for establishing this execution context is the thread call stack. If an API call to `NtOpenProcess` originates from shellcode residing in an unbacked memory region (`PAGE_EXECUTE_READWRITE` memory not mapped to a file on disk), standard detection logic flags it immediately.

To bypass this heuristic, modern post-exploitation frameworks (such as Cobalt Strike, SilentTrinity, and custom implants) implement **call stack spoofing**. By forging frame pointers, unwinding structures, or return addresses, an attacker can make malicious execution appear as though it originated from legitimate Microsoft binaries like `kernel32.dll` or `ntdll.dll`.

This article breaks down how Windows builds and inspects call stacks, how attackers manipulate stack frames to defeat telemetry, where current detection models fail, and how detection engineers can build resilient hunts to catch spoofed stacks.

---

## How Stack Telemetry Works in Windows

To detect stack anomalies, you first need to understand how the operating system and security tools capture and walk a thread’s execution stack.

### 1. The x64 Calling Convention and Unwinding Mechanics

On 32-bit Windows architectures, stack walking relied primarily on frame pointers (`EBP` chain). A function pushed `EBP` onto the stack, set `EBP` to `ESP`, and executed. Stack walkers simply followed the linked list of `EBP` pointers up the stack.

On 64-bit (x64) Windows, frame pointers were largely abandoned to free up general-purpose registers. Instead, x64 uses **Structured Exception Handling (SEH) unwind tables**. Every 64-bit executable module contains a `.pdata` (Exception Directory) section. This section maps function instruction address ranges to `RUNTIME_FUNCTION` and `UNWIND_INFO` structures.

When an exception occurs—or when an EDR or kernel callout walks the stack—the unwinder performs the following sequence:

1. Obtains the current Instruction Pointer (`RIP`) and Stack Pointer (`RSP`).
2. Locates the module containing `RIP` via the Process Environment Block (PEB) or Virtual Address Descriptor (VAD) tree.
3. Looks up the `RUNTIME_FUNCTION` entry in the module's `.pdata` table matching `RIP`.
4. Executes the unwinding codes inside `UNWIND_INFO` to calculate the previous frame’s `RSP` and `RIP` (the return address).
5. Repeats this process until it reaches the root frame (typically `ntdll!RtlUserThreadStart` or `kernel32!BaseThreadInitThunk`).

```
+-------------------------------------------------------+
|  ntdll!RtlUserThreadStart                             |  <-- Root Frame
+-------------------------------------------------------+
|  kernel32!BaseThreadInitThunk + 0x14                  |
+-------------------------------------------------------+
|  foo!WorkerFunction + 0x45                            |
+-------------------------------------------------------+
|  ntdll!NtOpenProcess + 0x14                           |  <-- Current RIP
+-------------------------------------------------------+
```

### 2. Telemetry Sources for Stack Inspection

Defenders receive stack telemetry primarily through three mechanisms:

* **Kernel Callouts (`ObRegisterCallbacks`, `PspCreateProcessNotifyRoutine`):** When a process requests a handle via `NtOpenProcess`, registered kernel drivers receive a callback. The driver can call `Kernel StackWalk` functions or capture the user-mode stack frame at the moment of the request.
* **ETW Threat Intelligence (`ETW-TI`):** The kernel logs security-relevant events directly to the `Microsoft-Windows-Threat-Intelligence` provider (e.g., `KERNEL_THREATINT_TASK_ALLOCVM`, `KERNEL_THREATINT_TASK_READPROCESSMEMORY`). Many events include user-space stack traces.
* **Sysmon (Event ID 10 & 8):** Sysmon captures process access and remote thread creation events, logging a formatted call stack string representing the sequence of modules and offsets loaded at the time of execution.

---

## The Evasion Technique: Call Stack Spoofing

Attackers target a core defense weak point: **if the EDR evaluates return addresses in the call stack, modifying those addresses makes an unbacked payload look like a legitimate DLL caller.**

Call stack spoofing generally falls into three execution paradigms.

### Technique A: Return Address Overwriting (Gadget Chains)

Before issuing a direct syscall or calling an API like `VirtualAlloc`, the payload modifies the return address on the stack.

1. The payload allocates space for arguments.
2. It pushes a legitimate return address (e.g., an address within `kernel32.dll` following a `CALL` instruction) onto the stack.
3. It executes the target function or system call.
4. When the EDR kernel callback fires, the kernel walks the stack and sees the fake return address belonging to `kernel32.dll`.
5. Upon return from the syscall, control returns to a gadget that restores execution back to the malicious unbacked memory buffer.

### Technique B: Synthetic Stack Frames

Simple return address overwrites often fail strict unwinding checks because the x64 stack unwinder verifies that each stack frame aligns with valid `UNWIND_INFO` descriptors. If an unwinder encounters a stack layout that breaks register allocation boundaries, it fails or triggers an invalid stack alert.

Advanced implants build complete **synthetic stacks**:

* The implant dynamically locates real module `.pdata` unwind records.
* It allocates a stack region that mirrors the exact frame sizes, unwind codes, and register saves expected by the unwind engine for chosen legitimate functions (e.g., `workertool.dll` -> `kernel32.dll` -> `ntdll.dll`).
* The synthetic stack satisfies structural integrity during stack walks executed by EDR components.

### Technique C: Proxy Execution via Fibers or ROP

Instead of running malicious logic directly on the main thread stack, the implant uses Windows Fibers (`CreateFiber`, `SwitchToFiber`) or sets up dynamic ROP chains. Execution hops to a thread using a legitimate, pre-existing stack frame while the core payload logic remains suspended or hidden in non-executable/unbacked memory until invoked.

---

## Where Simple Detections Fail

When engineers first approach stack-based detection, they often write rules such as:

> *"Flag any process opening LSASS if the source stack contains `UNKNOWN` or unbacked memory modules."*

While effective against off-the-shelf tools, this rule misses sophisticated implementations due to specific telemetry limitations:

1. **Unwind Table Spoofing:** If an attacker crafts synthetic frames using real PE module offsets, the stack walker successfully unwinds through legitimate DLL paths. The EDR sees:
   `ntdll.dll!NtOpenProcess` -> `kernel32.dll!OpenProcess` -> `app.exe!main`
   No `UNKNOWN` frames appear in the log.

2. **In-Memory Thread Hijacking:** If an attacker injects code into an existing thread (e.g., via `SetThreadContext`) and executes a syscall while retaining the thread's original allocated stack frame, the stack unwinder reports the original, perfectly valid caller stack.

3. **User-Space vs. Kernel Telemetry Truncation:** To prevent kernel blue screens and minimize latency, kernel stack walkers limit stack depth (often capturing only 8 to 16 frames) or skip walking frame pointers if user-mode memory pages are paged out to disk (`PAGE_FAULT_IN_NONPAGED_AREA`). An attacker who places spoofed frames deep within the stack boundary can bypass truncated depth checks.

---

## Detection Engineering & Practical Hunting Strategy

Detecting spoofed call stacks requires looking beyond simple string matches for `UNKNOWN` memory. You must combine structural stack validation, memory state correlation, and event telemetry.

### 1. Identifying Unbacked Memory Execution (Sysmon Event ID 10)

Sysmon Event ID 10 captures process handle creation (`ProcessAccess`). The `CallStack` field formats the stack trace as a sequence of `Module+Offset` strings.

#### Typical Legitimate Call Stack:
```xml
<Data Name="CallStack">
  C:\Windows\SYSTEM32\ntdll.dll+9d1a4|
  C:\Windows\System32\KERNELBASE.dll+2c25e|
  C:\Windows\System32\KERNEL32.DLL+14d5d|
  C:\Program Files\ExampleApp\app.exe+12a0
</Data>
```

#### Malicious Call Stack (Unspoofed / Direct Syscall):
```xml
<Data Name="CallStack">
  UNKNOWN(0000021A4B900000)+1040|
  C:\Windows\SYSTEM32\ntdll.dll+9d1a4|
  C:\Windows\System32\KERNELBASE.dll+2c25e
</Data>
```

When stack spoofing is active, the `UNKNOWN` frame is suppressed. However, attackers frequently leave subtle artifacts:

* **Missing Module Offsets:** The return address points to a module, but the offset within the module lands on an invalid instruction (e.g., inside an empty padding region or not directly following a `CALL` instruction).
* **Top-Level Frame Discrepancy:** The root frame of a standard thread is almost always `ntdll.dll!RtlUserThreadStart` or `kernel32.dll!BaseThreadInitThunk`. Stacks that truncate prematurely or start in unusual exports indicate manual stack construction.

### 2. KQL Detection Query: Spotting Stack Anomaly Artifacts

The following Kusto Query Language (KQL) query searches Microsoft Sentinel / Defender for Endpoint (`DeviceEvents` / `DeviceProcessEvents`) for process access calls targeting sensitive processes (`lsass.exe`) where the call stack exhibits structural inconsistencies.

```kql
// Detection: Anomous Process Access Call Stack Analysis
DeviceEvents
| where ActionType == "ProcessAccess"
| extend TargetProcess = tolower(tostring(AdditionalFields.TargetImage))
| where TargetProcess endswith @"\lsass.exe"
| extend CallStack = tostring(AdditionalFields.CallStack)
| extend GrantedAccess = tostring(AdditionalFields.GrantedAccess)
// Focus on high-privilege access masks (e.g., PROCESS_VM_READ, PROCESS_VM_WRITE, PROCESS_ALL_ACCESS)
| where GrantedAccess in ("0x1410", "0x1010", "0x1f0fff", "0x143a")
| extend StackFrames = split(CallStack, "|")
| extend TopFrame = tostring(StackFrames[0])
| extend BottomFrame = tostring(StackFrames[array_length(StackFrames)-1])
| where 
    // Case 1: Stack contains explicitly unbacked memory
    CallStack contains "UNKNOWN" 
    // Case 2: Call stack originates directly from ntdll without standard API wrapper (Direct Syscall indicator)
    or (TopFrame startswith "ntdll.dll" and not(CallStack contains "KERNELBASE.dll" or CallStack contains "KERNEL32.DLL"))
    // Case 3: Truncated or missing root thread entry frames
    or not(BottomFrame contains "RtlUserThreadStart" or BottomFrame contains "BaseThreadInitThunk")
| project Timestamp, DeviceName, InitiatingProcessFileName, TargetProcess, GrantedAccess, CallStack
```

### 3. Advanced Strategy: Kernel-Level Stack Unwind Verification

If you are developing custom detection logic using ETW-TI or a kernel driver, perform validation beyond simple string parsing:

1. **Verify Return Address Instruction Alignment:** Parse the byte sequence immediately preceding the return address `RIP`. The preceding instruction **must** be a valid `CALL` opcode (`E8`, `FF /2`, etc.). If a return address points to an address following a `NOP`, `MOV`, or `INT3`, the stack frame is forged.
2. **Cross-Reference VAD State:** Query the Virtual Address Descriptor (VAD) for each frame address.
   * Is the memory region mapped to `MEM_COMMIT` with `PAGE_EXECUTE_READ`?
   * Is the memory backed by a verified `FILE_OBJECT` on disk?
   * If `FILE_OBJECT == NULL`, the frame resides in dynamically allocated memory (shellcode buffer).
3. **Validate Thread Execution Stack Limits:** Check `RSP` against the thread’s allocated stack boundaries defined in the Thread Environment Block (TEB) (`StackBase` and `StackLimit`). If `RSP` falls outside these bounds during a system call, the thread is running on a spoofed or pivot stack.

---

## Practical Handling of False Positives

When hunting for call stack anomalies, defenders frequently encounter high-volume false positives triggered by legitimate applications. 

### Common Sources of Benign Stack Anomalies:

1. **Just-In-Time (JIT) Compilers:** Runtimes like .NET (`clr.dll`), Java (`jvm.dll`), and Node.js/V8 (used in Electron apps like Slack and Teams) dynamically compile code into executable memory buffers. These frames appear as unbacked (`UNKNOWN`) or lack standard PE headers.
2. **Security & Anti-Cheat Software:** Security agents and game anti-cheat solutions rely heavily on inline API hooking and custom trampolines. Their stack traces often transition between legitimate modules and proprietary memory regions.
3. **DRM & Obfuscated Binaries:** Applications protected by packers (e.g., VMProtect, Themida) manipulate control flow and execute from dynamically decrypted memory segments, creating non-standard stack unwind patterns.

### Noise Reduction Techniques:

* **Scope by Target Process:** Restrict strict call-stack unwinding checks to sensitive execution targets (`lsass.exe`, `winlogon.exe`, `csrss.exe`) rather than monitoring all system processes equally.
* **Correlate with Memory Protections:** Filter out JIT engines by verifying if the parent process loaded runtime modules (e.g., `clr.dll`, `coreclr.dll`). Real JIT allocations typically map within predictable memory ranges managed by the runtime environment.

---

## Operational Summary

Call stack spoofing weakens basic string-matching detections, but it leaves actionable side effects across system telemetry. Defensive architectures should apply a layered approach:

1. **Do not rely solely on module names in stack traces.** Frame strings can be forged by populating stacks with valid module offsets.
2. **Enforce instruction checks.** Inspect return addresses to ensure they directly follow legitimate `CALL` instructions within signed PE images.
3. **Correlate stack frames with memory backing.** Validate that every stack frame points to executable memory that is actively backed by a legitimate file on disk.
4. **Monitor critical target boundaries.** Focus continuous stack analysis on handle requests directed at credential stores and core system processes.
