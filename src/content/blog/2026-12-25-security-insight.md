---
title: "Understanding Windows Authentication Logs: Tracking Logins with Event IDs 4624 and 4625"
description: "Learn how Windows records successful and failed login attempts, what Event IDs 4624 and 4625 tell you, and how security analysts use logon types to spot suspicious activity."
date: "2026-12-25"
tags: ["Cybersecurity", "Security Operations"]
category: "Cyber Security"
difficulty: "Beginner"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-25-understanding-windows-authentication-logs-tracking-logins-with-event-ids-4624-an.svg"
---

When you start working in security operations, one of the first data sources you will encounter is host telemetry—the recorded activity happening on individual computers and servers. Among all host logs, authentication events are some of the most frequently analyzed. 

Every time a user logs into a Windows system, unlocks a screen, accesses a network share, or fails to type their password correctly, Windows records the event in its Security log. Knowing how to read these events allows defenders to distinguish normal user behavior from malicious activity, such as password guessing or unauthorized remote connections.

This guide breaks down the basics of Windows authentication logging, focusing on two fundamental Event IDs: 4624 and 4625.

---

## The Basics: What Is an Event ID?

Before looking at specific logs, it helps to understand how Windows stores this information. 

Windows includes a built-in logging mechanism called the **Windows Event Log**. You can view these logs directly on a machine using the built-in tool **Event Viewer** (`eventvwr.msc`). Windows categorizes logs into several channels, such as *System*, *Application*, and *Security*.

An **Event ID** is simply a numeric identifier assigned to a specific type of action. For example:
* **Event ID 4624**: An account was successfully logged on.
* **Event ID 4625**: An account failed to log on.

When an attacker attempts to guess a user's password, or when a legitimate employee logs into their laptop in the morning, Windows generates these specific event numbers.

---

## Successful Logins: Event ID 4624

Event ID 4624 is generated whenever an authentication request succeeds. This applies to real human users typing passwords, as well as background system services starting up under specific service accounts.

### Key Fields in Event 4624

When you inspect a 4624 event, you will see a text block with numerous fields. When analyzing an event, focus on these primary fields:

* **TargetUserName**: The account name that logged in (e.g., `jsmith` or `SYSTEM`).
* **TargetDomainName**: The domain or computer name associated with the account.
* **LogonType**: A numeric code indicating *how* the login occurred (more on this below).
* **IpAddress**: The source network address that requested the login.
* **WorkstationName**: The host name of the computer where the login request originated.

### Example Log Snippet

Here is a simplified example of what the detail pane of Event 4624 looks like:

```text
An account was successfully logged on.

Subject:
    Security ID:        S-1-0-0
    Account Name:       -

New Logon:
    Security ID:        S-1-5-21-123456789-987654321-1001
    Account Name:       jsmith
    Account Domain:     CORP
    Logon ID:           0x1F4B2

Logon Information:
    Logon Type:         10
    Restricted Admin Mode: -

Network Information:
    Workstation Name:   WORKSTATION-01
    Source Network Address: 192.168.1.50
    Source Port:        51234
```

---

## Decoding "Logon Types"

The **Logon Type** field inside Event 4624 and 4625 is one of the most useful fields for security analysts. It tells you the mechanism used to authenticate. 

Here are the most common Logon Types you will encounter:

| Logon Type | Name | Practical Meaning |
| :--- | :--- | :--- |
| **2** | Interactive | Someone physically typed credentials into the computer keyboard/screen. |
| **3** | Network | A user or process connected over the network (e.g., accessing a shared folder or printer). |
| **4** | Batch | A scheduled task executed under a specified user account. |
| **5** | Service | A background Windows Service started up using a registered account. |
| **7** | Unlock | A user unlocked a previously locked workstation. |
| **10** | RemoteInteractive | Someone logged in remotely using Remote Desktop Protocol (RDP). |

### Why Logon Types Matter to Defenders

Context is everything in security monitoring. 

If account `jsmith` generates a **Logon Type 2** at 9:00 AM on their assigned laptop, that is standard behavior. 

However, if account `jsmith` generates a **Logon Type 10** (RDP) at 3:00 AM originating from an external or unexpected internal IP address (`192.168.1.50`), that warrants immediate investigation. The logon type immediately narrows down how the access occurred.

---

## Failed Logins: Event ID 4625

Event ID 4625 is generated every time an authentication attempt fails. This happens when someone enters an incorrect password, attempts to log into a disabled account, or tries to access a machine outside authorized hours.

### Key Fields in Event 4625

In addition to the fields present in successful logons, Event 4625 includes failure codes that explain *why* the attempt failed:

* **Status**: The overall failure code (in hexadecimal format).
* **SubStatus**: The specific underlying reason for the failure.

### Common Failure SubStatus Codes

* **`0xC000006A`**: Mis-typed password (correct username, wrong password).
* **`0xC0000064`**: User name does not exist.
* **`0xC0000072`**: The target account is currently disabled.
* **`0xC0000234`**: The target account is locked out due to too many failed attempts.

### Example Log Snippet

```text
An account failed to log on.

Subject:
    Security ID:        S-1-0-0
    Account Name:       -

Account For Which Logon Failed:
    Security ID:        S-1-0-0
    Account Name:       administrator
    Account Domain:     WORKSTATION-02

Failure Information:
    Failure Reason:     Unknown user name or bad password.
    Status:             0xC000006D
    Sub Status:         0xC000006A

Logon Information:
    Logon Type:         3

Network Information:
    Workstation Name:   ATTACK-BOX
    Source Network Address: 10.0.0.15
```

---

## Practical Investigation Scenarios

How do security analysts use these logs during daily monitoring? Here are two common scenarios.

### Scenario 1: Spotting Brute-Force Attacks

A **brute-force attack** occurs when an attacker automatedly tries many passwords against an account hoping to guess the right one.

* **What the logs look like:** You will see a sudden spike of Event ID 4625 logs occurring within seconds or minutes for the same account (or targeting multiple accounts from the same source IP). The SubStatus code will usually be `0xC000006A` (bad password).
* **What to check:** 
  1. Is the source IP internal or external?
  2. Did a successful Event ID 4624 follow the series of failed 4625 events? If yes, the attacker may have successfully guessed the password.

### Scenario 2: Detecting Unauthorized RDP Access

Attackers who gain remote control of a network often attempt to move laterally between machines using Remote Desktop Protocol (RDP).

* **What the logs look like:** An Event ID 4624 with **Logon Type 10**.
* **What to check:**
  1. Does this user typically use RDP to connect to this server?
  2. Is the source IP address expected (such as an internal management jump box) or unexpected (a standard workstation IP or an unrecognized address)?

---

## Common Pitfalls and Limitations

While authentication logs are essential, analysts should be aware of a few nuances:

1. **Local vs. Network IPs:** When a local process generates a logon event, the `Source Network Address` field may display `127.0.0.1`, `::1` (IPv6 localhost), or simply a dash (`-`). This does not mean the log is corrupted; it simply indicates local execution.
2. **Service Account Noise:** Expired service account passwords can generate thousands of 4625 events in minutes as background tasks repeatedly fail to authenticate. Before assuming an active cyberattack, check if the username belongs to an automated service.
3. **Log Volatility:** On busy domain controllers or servers, security logs can overwrite quickly if the log storage size limits are set too low. Organization-wide centralized logging is usually required to retain history long enough for deep analysis.

---

## Getting Hands-On

If you want to practice reading these logs right now on a Windows machine:

1. Press `Win + R`, type `eventvwr.msc`, and press Enter.
2. In the left panel, expand **Windows Logs** and select **Security**.
3. In the right pane, click **Filter Current Log...**.
4. In the box labeled `<All Event IDs>`, enter `4624, 4625` and click **OK**.

Take time to look through your own system logons. Identify when your account authenticated, check the `Logon Type` values, and note how background system accounts operate alongside your interactive session. Building familiarity with normal logs makes identifying anomalies far easier when analyzing suspicious events.
