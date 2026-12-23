---
title: "Detecting AppDomain Manager Injection: CLR Mechanics, ETW Telemetry, and Detection Engineering"
description: "An in-depth analysis of AppDomain Manager injection techniques, CLR assembly loading telemetry, ETW provider insights, and practical detection engineering strategies."
date: "2026-12-23"
tags: ["Threat Detection", "Detection Engineering", "Security Operations", "Windows Security"]
category: "Cyber Security"
difficulty: "Advanced"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-23-detecting-appdomain-manager-injection-clr-mechanics-etw-telemetry-and-detection-.svg"
---

AppDomain Manager Injection has emerged as a reliable execution and persistence mechanism for adversaries seeking to bypass Application Control policies (such as AppLocker or Windows Defender Application Control) and execute arbitrary managed code within trusted, signed binaries. By taking advantage of how the Microsoft .NET Common Language Runtime (CLR) bootstraps enterprise applications, an attacker can force a legitimate signed application to load an untrusted assembly upon startup—often before the main application code even executes.

For security operations and detection engineers, identifying this technique requires moving beyond simple process creation telemetry. Defenders must understand the internal initialization path of the CLR, the specific environment variables and configuration files that dictate assembly resolution, and how to instrument Event Tracing for Windows (ETW) to surface anomalous assembly loads.

## Mechanical Breakdown of AppDomain Manager Injection

When a .NET process initializes (or when a native process hosts the CLR via interfaces like `ICLRRuntimeHost`), the runtime determines how application domains (`AppDomain`) are managed. An `AppDomain` acts as an isolated execution environment for managed code within a process. 

By default, the runtime creates a default `AppDomain` using the standard `System.AppDomainManager` class. However, developers—and by extension, attackers—can override this behavior by directing the runtime to instantiate a custom class derived from `System.AppDomainManager`.

An attacker can force the CLR to instantiate a custom `AppDomainManager` through two primary vectors: application configuration files and system/process environment variables.

### Vector 1: Configuration File Hijacking

Every .NET executable can have an accompanying XML configuration file named `<executable_name>.exe.config` located in the same directory. Within the `<runtime>` configuration node, two specific XML tags control the loading of custom AppDomain managers:

- `appDomainManagerAssembly`: Specifies the display name, strong name, or path of the assembly containing the custom manager.
- `appDomainManagerType`: Specifies the fully qualified type name of the class inheriting from `System.AppDomainManager`.

```xml
<configuration>
   <runtime>
      <appDomainManagerAssembly value="PayloadAssembly, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
      <appDomainManagerType value="ExploitPayload.CustomAppDomainManager" />
   </runtime>
</configuration>
```

When a signed binary (e.g., `MSBuild.exe`, `PresentationHost.exe`, or a custom corporate executable) launches, the CLR parses this configuration file. Before running the target application's main entry point, the CLR attempts to locate `PayloadAssembly.dll`, load it into the process space, and instantiate `ExploitPayload.CustomAppDomainManager`.

### Vector 2: Environment Variable Overrides

Alternatively, the CLR supports system-wide or process-level overrides via environment variables. If these variables are set, the runtime prioritizes them even without an explicit `.config` file present:

- `APPDOMAIN_MANAGER_ASM`: Defines the assembly name or path to be loaded.
- `APPDOMAIN_MANAGER_TYPE`: Defines the type implementing the custom manager.
- `COMPLUS_Version`: (Optional) Forces a specific CLR version.

```cmd
set APPDOMAIN_MANAGER_ASM=PayloadAssembly, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null
set APPDOMAIN_MANAGER_TYPE=ExploitPayload.CustomAppDomainManager
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe
```

When `MSBuild.exe` executes under this process tree, it inherits these environment variables, forcing the CLR to load `PayloadAssembly.dll` from the working directory or probing path before processing any build files.

### The C# Payload Structure

For the injection to succeed without crashing the host binary immediately, the malicious assembly typically exposes a custom class extending `AppDomainManager` and overrides the `InitializeNewDomain` method:

```csharp
using System;
using System.Runtime.InteropServices;

namespace ExploitPayload
{
    public class CustomAppDomainManager : AppDomainManager
    {
        public override void InitializeNewDomain(AppDomainSetup appDomainInfo)
        {
            // Execute shellcode, drop payload, or initiate C2 beacon
            ExecutePayload();

            // Pass control back to standard initialization to maintain stability
            base.InitializeNewDomain(appDomainInfo);
        }

        private void ExecutePayload()
        {
            // Unmanaged execution, memory allocation, or process creation logic
        }
    }
}
```

Because `InitializeNewDomain` executes early in the process lifecycle, security tooling monitoring process startup might observe standard signed process creation parameters while missing the malicious managed thread initializing in memory.

---

## Telemetry Sources and Signal Availability

Detecting AppDomain Manager Injection requires combining host file modification telemetry, process environment inspection, and low-level CLR instrumentation.

```
       +-------------------------------------------------------+
       |                  Process Execution                    |
       |  (Target Binary Launches e.g., MSBuild.exe / Custom)  |
       +---------------------------+---------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |             CLR Initialization & Parsing              |
       | Inspects Environment Variables or <appname>.exe.config|
       +---------------------------+---------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |              Managed Assembly Execution               |
       |   Loads Custom AppDomainManager Assembly from Disk    |
       +---------------------------+---------------------------+
                                   |
         +-------------------------+-------------------------+
         |                                                   |
         v                                                   v
+-----------------------------------+   +------------------------------------+
|        Sysmon / EDR Logs          |   |          ETW Telemetry             |
| - Event ID 11: .config creation   |   | Provider: DotNETRuntime            |
| - Event ID 7: DLL/Assembly Load   |   | Event ID 15: AppDomainLoad         |
| - Event ID 1: Process Env Vars    |   | Event ID 18: AssemblyLoad          |
+-----------------------------------+   +------------------------------------+
```

### 1. File System Telemetry (Sysmon Event ID 11 / EDR)

Monitoring file creation events for `.exe.config` files provides early indication of configuration hijacking. Pay attention to:
- `.exe.config` files created in writable directories outside `C:\Program Files` or `C:\Windows`.
- Untrusted user processes modifying existing `.exe.config` files belonging to administrative tools or system binaries.

### 2. Process Creation & Environment Variables (Sysmon Event ID 1 / Audit Process Creation 4688)

Standard Process Creation events usually do not capture environment variables unless explicit command-line or environment logging is enabled. If your EDR or OS logging captures process environment blocks, any process launched with `APPDOMAIN_MANAGER_ASM` or `APPDOMAIN_MANAGER_TYPE` present should trigger immediate scrutiny.

### 3. ETW Provider: `Microsoft-Windows-DotNETRuntime`

The primary source of deep context for .NET execution is the `Microsoft-Windows-DotNETRuntime` ETW provider (`{e13c0d23-ccbc-4e12-931b-d9cc2eee27e4}`).

Key keywords and events to monitor include:

- **Keyword**: `LoaderKeyword` (`0x8`)
- **Event ID 15 (`AppDomainLoad`)**: Emitted when a new `AppDomain` is initialized within a process. The event metadata includes the `AppDomainName`, `AppDomainId`, and initialization flags.
- **Event ID 18 (`AssemblyLoadStarted` / `AssemblyLoad`)**: Emitted when a managed assembly is loaded into an `AppDomain`. Fields include `AssemblyName`, `AssemblyPath`, and `FullyQualifiedAssemblyName`.

When an AppDomain Manager Injection occurs, ETW captures the loading of an unbacked or non-standard assembly into a process before standard application libraries complete initialization.

---

## Detection Engineering Strategies & Queries

Below are targeted queries designed for enterprise SIEM platforms and threat hunting workflows.

### Strategy 1: Detecting `.exe.config` Drops in Non-Standard Locations (KQL)

This query identifies file creation events targeting executable configuration files created in user-writable paths, temporary directories, or unexpected system locations.

```kql
DeviceFileEvents
| where FolderPath endswith ".exe.config"
| where ActionType in ("FileCreated", "FileModified")
| where not(FolderPath startswith @"C:\Program Files" or FolderPath startswith @"C:\Program Files (x86)")
| extend TargetExecutable = replace_string(FileName, ".config", "")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, FolderPath, TargetExecutable, RequestingProcessId = InitiatingProcessId
| sort by Timestamp desc
```

### Strategy 2: Environment Variable Telemetry Hunting (KQL)

If environment block telemetry is enabled in your EDR (e.g., via Defender for Endpoint process creation events or custom process audit logs):

```kql
DeviceProcessEvents
| where EnvironmentVariables has "APPDOMAIN_MANAGER_ASM" 
   or EnvironmentVariables has "APPDOMAIN_MANAGER_TYPE"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, FolderPath, EnvironmentVariables, ParentProcessFileName
```

### Strategy 3: Sysmon Rule for Configuration Modifications

A targeted Sysmon rule block targeting both the configuration file drop and subsequent unmanaged/managed DLL loading in abnormal paths:

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <!-- Detect creation of .exe.config files in suspicious locations -->
    <RuleGroup level="include" default="include">
      <FileCreate onmatch="include">
        <TargetFilename condition="end with">.exe.config</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <RuleGroup level="exclude" default="include">
      <FileCreate onmatch="exclude">
        <TargetFilename condition="begin with">C:\Program Files</TargetFilename>
        <TargetFilename condition="begin with">C:\Program Files (x86)</TargetFilename>
      </FileCreate>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

### Strategy 4: Correlating ETW Assembly Load Telemetry with Process Metadata

When consuming ETW trace logs from `Microsoft-Windows-DotNETRuntime`, look for processes loading assemblies where the file properties do not match the expected publisher signature, or assemblies loaded from temporary folders (`AppData\Local\Temp`, `Public`, `C:\PerfLogs`).

A high-confidence indicator is when a signed binary loads a managed DLL that:
1. Is not digitally signed by a trusted vendor.
2. Contains generic or missing compilation metadata (e.g., missing PDB paths, randomized assembly names).
3. Is loaded immediately following CLR startup without preceding legitimate application module loads.

---

## Operational Trade-Offs and Tuning

When implementing detections for AppDomain Manager Injection, detection engineers must account for legitimate enterprise software patterns.

### 1. Developer Workstations and Build Servers
Software developers, build agents (e.g., Azure DevOps agents, Jenkins runners), and corporate tools frequently use custom `AppDomainManager` implementations for profiling, code coverage analysis, software instrumentation, and diagnostic monitoring. 
- **Tuning Approach**: Exclude specific build paths or signed developer binaries based on internal certificate validation rather than broad folder exclusions.

### 2. Managed Enterprise Applications
Certain enterprise products (e.g., specialized CAD software, legacy banking applications, localized business software) utilize custom domain managers to implement custom assembly resolving logic or isolate plugin architecture.
- **Tuning Approach**: Establish a baseline of known-good `AppDomainManager` assemblies across your environment. Index the hash (`SHA256`) and strong name attributes of approved custom managers.

### 3. ETW Evasion Gaps
Adversaries aware of ETW-based detections may attempt to patch `EtwEventWrite` in memory or manipulate the `Microsoft-Windows-DotNETRuntime` trace session before loading secondary payloads.
- **Mitigation**: Combine ETW assembly load telemetry with raw file system writes, process command-line inspections, and memory scans for unbacked executable memory pages (`PAGE_EXECUTE_READWRITE`) within .NET host processes.

---

## Defensive Recommendations and Hardening

To mitigate the risk of AppDomain Manager Injection across enterprise endpoints, defenders should enforce strict application control policies and file integrity rules:

1. **Enforce WDAC (Windows Defender Application Control)**: Configure WDAC policies to control both native binaries and managed assemblies. WDAC validates code integrity before the CLR executes assembly code, blocking untrusted custom `AppDomainManager` payloads regardless of `.config` file settings.
2. **Restrict Directory Access Control Lists (ACLs)**: Ensure application installation directories containing executable configuration files restrict write permissions to administrative accounts. Prevent low-privileged users from dropping `.config` files into standard application directories.
3. **Monitor Process Environment Injection**: Monitor API calls targeting process creation with modified environment blocks (e.g., `CreateProcessInternalW` with custom environment pointers).
4. **Audit Binary Signatures for Loaded Assemblies**: Mandate strong-named assemblies and signature verification within custom managed infrastructure where applicable.

---

## Conclusion

AppDomain Manager Injection demonstrates how adversaries take advantage of native runtime execution mechanics to bypass security boundary assumptions. By abusing legitimate configuration paths and environment variables, attackers convert trusted binaries into execution proxies for managed payloads.

Building robust defenses against this technique requires looking beyond process execution context. Combining targeted file system auditing, process environment telemetry, and ETW assembly load telemetry allows detection engineers to identify anomalous runtime initialization patterns before post-exploitation activity takes hold.
