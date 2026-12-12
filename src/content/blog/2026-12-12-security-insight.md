---
title: "Detecting DLL Side-Loading: Telemetry, Search Order Mechanics, and Detection Strategies"
description: "An in-depth look at how attackers exploit Windows DLL search order, the telemetry required to spot side-loading, and practical detection logic for SOC analysts."
date: "2026-12-12"
tags: ["Threat Detection", "Endpoint Security", "Windows Security", "Detection Engineering"]
category: "Cyber Security"
difficulty: "Intermediate"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-12-detecting-dll-side-loading-telemetry-search-order-mechanics-and-detection-strate.svg"
---

Adversaries frequently look for ways to execute malicious code while bypassing endpoint detection response (EDR) solutions and application controls. One of the most common and persistent techniques used to achieve this is dynamic-link library (DLL) side-loading.

Instead of writing a custom executable that will trigger security alerts or fail application allowlisting checks, an attacker leverages a legitimate, trusted, and often digitally signed executable to load a malicious DLL. Because the host process is legitimate, traditional path- or hash-based controls often fail to stop the execution.

Understanding how Windows handles dynamic linking, what telemetry records this behavior, and how to construct robust detections is essential for defense teams.

---

## Understanding Windows DLL Search Order

To understand side-loading, we first need to look at how the Windows Loader (`NTDLL.dll`) resolves library dependencies when an application starts.

When an executable calls `LoadLibrary`, `LoadLibraryEx`, or relies on implicit linking via its Import Address Table (IAT), Windows searches for the requested DLL in a specific sequence. When `SafeDllSearchMode` is enabled (which is default across modern Windows releases), the search order follows this path:

1. **The directory from which the application loaded.**
2. **System directory** (e.g., `C:\Windows\System32`).
3. **16-bit System directory** (rarely relevant on modern x64 OSs).
4. **Windows directory** (e.g., `C:\Windows`).
5. **The current working directory.**
6. **Directories listed in the `PATH` environment variable.**

There is an important exception to step 1: **KnownDLLs**.

Windows maintains a registry key at `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`. Libraries listed here (such as `kernel32.dll`, `ntdll.dll`, `user32.dll`, and `rpcrt4.dll`) are preloaded into memory object directories by the kernel. The OS will always resolve these from `%SystemRoot%\System32`, ignoring the application directory.

However, hundreds of third-party and non-core Microsoft DLLs are **not** listed in `KnownDLLs`. If a application depends on a DLL that isn't protected by `KnownDLLs`, Windows looks in the **application's current execution directory first**.

```
[Target Executable Execution]
         │
         ▼
Is DLL in KnownDLLs? ──(Yes)──► Load from System32
         │
        (No)
         ▼
Does DLL exist in Application Directory? ──(Yes)──► Load local DLL (Side-Loading Vector)
         │
        (No)
         ▼
Search System32 ──► Windows ──► Current Dir ──► PATH
```

---

## Anatomy of a Side-Loading Attack

In a standard side-loading scenario, the attacker performs the following steps:

1. **Finds a signed, trusted executable** that imports a DLL by name without using absolute paths or strict signature validation. 
2. **Identifies the targeted DLL name** (e.g., `VERSION.dll`, `PROPSYS.dll`, `D3DCOMPILER_47.dll`, or a vendor-specific DLL like `log.dll`).
3. **Creates a malicious payload DLL** using the target name, exporting the functions expected by the executable so the binary doesn't crash (often using proxy DLL technique / DLL forwarding).
4. **Drops both files into a user-writable directory** such as `C:\Users\Public\Downloads\` or `C:\AppData\Local\Temp\`.
5. **Executes the signed binary.** The signed binary starts, requests the target DLL, loads the malicious DLL from its local directory, and runs the attacker code in the process space of the trusted binary.

Because the process running in Process Explorer or EDR appears as a legitimate Microsoft or vendor-signed executable, simple parent-child process checks or binary signature rules won't flag the initial launch.

---

## Telemetry Sources for Detection

To detect side-loading effectively, you need visibility into both binary creation events and image load events.

### 1. Sysmon Event ID 7 (Image Loaded)
Sysmon Event ID 7 logs every time a process loads a DLL module into its virtual address space. Key fields to evaluate include:

* `Image`: The executable loading the module.
* `ImageLoaded`: The full file path of the loaded DLL.
* `Signed`: Signature status of the loaded DLL (`true`/`false`).
* `SignatureStatus`: Detailed signature details (`Valid`, `Invalid`, `Unsigned`).
* `Hashes`: SHA256 of the loaded module.

### 2. Windows Security Event ID 4688 / Sysmon Event ID 1 (Process Creation)
Process creation logs provide context on where the executable was launched from and its command line arguments. Key fields:

* `NewProcessName` / `Image`: The full path of the binary.
* `ParentProcessName` / `ParentImage`: Who spawned it.

### 3. Sysmon Event ID 11 (File Create)
Useful for tracking when an executable and DLL are written to disk together in anomalous paths right before execution.

---

## Detection Strategies & Logic

Detecting DLL side-loading relies on observing anomalies in execution paths, digital signature mismatches, or high-risk DLL loads.

### Strategy 1: Signed Binaries Running from Non-Standard Paths

Legitimate software usually runs from protected system directories (`C:\Program Files\`, `C:\Program Files (x86)\`, or `C:\Windows\System32\`). When a system tool or software update binary executes from `AppData`, `Temp`, or `Public`, it warrants scrutiny.

#### Example KQL Query (Microsoft Defender for Endpoint / Sentinel):

```kql
DeviceProcessEvents
| where FolderPath !startswith @"C:\Program Files" 
    and FolderPath !startswith @"C:\Program Files (x86)"
    and FolderPath !startswith @"C:\Windows\System32"
    and FolderPath !startswith @"C:\Windows\SysWOW64"
| where ActionType == "ProcessCreated"
// Focus on common side-loaded system binaries or updaters
| where ProcessVersionInfoOriginalFileName in~ (
    "workFolders.exe", 
    "OneDriveStandaloneUpdater.exe", 
    "GfxDownloadWrapper.exe",
    "calc.exe"
)
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessVersionInfoOriginalFileName, InitiatingProcessCommandLine
```

### Strategy 2: Unsigned or Differentially Signed DLLs Loaded by Signed Binaries

A robust signal for side-loading is when a binary signed by a trusted authority (e.g., Microsoft Corporation) loads a module that is unsigned or signed by an unrelated entity from the same directory as the executable.

#### Example Splunk Search (Sysmon Event ID 7):

```splunk
index=sysmon EventCode=7
| eval ImageDirectory=replace(Image, "\\[^\\]+$", "")
| eval LoadedDirectory=replace(ImageLoaded, "\\[^\\]+$", "")
| where ImageDirectory = LoadedDirectory
| where NOT (
    ImageLoaded LIKE "C:\\Windows\\System32\\%" OR 
    ImageLoaded LIKE "C:\\Windows\\SysWOW64\\%" OR 
    ImageLoaded LIKE "C:\\Program Files\\%" OR 
    ImageLoaded LIKE "C:\\Program Files (x86)\\%"
)
| where Signed="false" OR SignatureStatus!="Valid"
| stats count by host, Image, ImageLoaded, Signed, SignatureStatus
```

This query looks for cases where:
1. The loaded DLL resides in the exact same directory as the executable.
2. The path is outside standard system/program directories.
3. The loaded DLL is unsigned or has an invalid signature.

---

## Investigation Workflow

When an alert flags a potential DLL side-loading event, follow this investigation process:

```
[Alert Fired: Suspicious Module Load]
                  │
                  ▼
   Check Executable & Loaded DLL Paths
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
Same Directory?      Standard Path? (System32 / Program Files)
   (High Risk)           (Likely Legitimate)
        │
        ▼
Verify Digital Signatures
        │
   ┌────┴──────────────────────────┐
   ▼                               ▼
Both Signed & Trusted?    DLL Unsigned / Signature Mismatch?
   │                               │
   ▼                               ▼
Inspect Export Table &      High Confidence Malicious Event:
File Creation History       Contain Host & Dump Artifacts
```

### 1. Confirm Location Anomalies
Compare `Image` (the executable path) and `ImageLoaded` (the DLL path). Are both running out of user-writable directories (`C:\Users\...\AppData\Local\Temp`, `C:\ProgramData`, `C:\Users\Public`)? 

### 2. Verify Digital Signatures
Check the signature of both files. A Microsoft-signed executable loading an unsigned DLL from `C:\Users\Public\Downloads\` is almost guaranteed to be malicious or poorly designed software operating dangerously.

### 3. Review File Creation Timeline
Look back 5 to 15 minutes prior to the process execution. Did a browser, archive utility (like `7z.exe` or `winrar.exe`), or script drop both the `.exe` and `.dll` at the same time? Attackers often deliver these in a single zip archive.

### 4. Inspect Network Connections
Check if the host process (`Image`) established outbound network connections immediately after loading the suspicious module. Since the process is a trusted binary, the traffic might masquerade as normal traffic, but the destination IP or domain will reveal the C2 infrastructure.

---

## Limitations and False Positives

While the detection concepts above are effective, analysts will encounter false positives that require tuning:

* **Portable Applications:** Users running standalone or portable software (e.g., portable versions of Wireshark, VS Code, or gaming clients) will frequently trigger "unsigned DLL loaded from user folder" rules.
* **Development Environments:** Developers compiling and testing custom DLLs locally in build directories (`C:\Dev\`, `C:\Users\...\source\repos\`) will regularly generate unsigned module load events.
* **Third-Party Updaters:** Some software vendors write updaters that drop binaries and helper libraries into `AppData\Local\Temp\` during updates, loading them locally before applying patches.

To handle these gracefully, build baseline exclusions around verified developer tools or specific directory structures tied to known enterprise software, rather than disabling unsigned DLL checks globally.

---

## Practical Defensive Recommendations

To mitigate DLL side-loading risk across your environment:

1. **Enable Strict Application Control:** Configure Windows Defender Application Control (WDAC) or AppLocker using rule combinations (Path + Publisher rules). Restrict execution from user-writable directories like `C:\Users\Public\`, `C:\ProgramData\`, and `%TEMP%`.
2. **Restrict User Write Permissions:** Ensure standard users do not have write access to system-wide application folders.
3. **Monitor Sysmon Event ID 7 Judiciously:** Image load logging can produce high volume. Filter Sysmon ID 7 to focus specifically on executable locations outside `System32` and `Program Files`, or track specific high-risk DLL names (`version.dll`, `wininet.dll`, `userenv.dll`, `dbghelp.dll`).
4. **Enforce Safe DLL Search Mode:** Ensure `SafeDllSearchMode` remains enabled via registry (`HKLM\System\CurrentControlSet\Control\Session Manager\SafeDllSearchMode = 1`), preventing the current working directory from taking precedence over system directories.

By pairing endpoint telemetry with an understanding of Windows library resolution, SOC teams can reliably detect side-loading attempts before adversaries successfully establish persistence or move laterally.
