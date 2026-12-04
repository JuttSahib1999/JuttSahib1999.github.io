---
title: "Understanding Port Scanning: How Defenders Spot Network Reconnaissance"
description: "Learn how port scanning works, why attackers use it to map network entry points, and how security analysts detect scanning activity in network logs."
date: "2026-12-04"
tags: ["Networking", "Cybersecurity Basics", "Threat Detection"]
category: "Cyber Security"
difficulty: "Beginner"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-04-understanding-port-scanning-how-defenders-spot-network-reconnaissance.svg"
---

Before an attacker can exploit a system, they need to know what systems exist and what services are running on them. They rarely guess blindly. Instead, they scan the target network to map out exposed doors and windows. 

This initial discovery phase is called **reconnaissance**, and the most common tool used during reconnaissance is a **port scan**. For security analysts, detecting a port scan is often the earliest opportunity to spot suspicious activity before an actual intrusion takes place.

To understand how port scanning works—and how to spot it—we first need to look at how computers talk to each other over a network.

---

## IP Addresses and Network Ports: The Apartment Analogy

Every device connected to a network gets an **IP (Internet Protocol) address**. This is a unique numerical label (like `192.168.1.50` or `172.16.0.10`) that identifies where a machine lives on the network. 

If an IP address is like the street address of an apartment building, a **port** is like an individual apartment number inside that building. A single computer can run multiple network services at the same time—such as a web server, an email server, and a file-sharing service. Ports allow incoming traffic to reach the exact service it was intended for.

Ports are identified by numbers ranging from **0 to 65535**. By default, certain well-known services always run on specific port numbers:

*   **Port 80 (HTTP):** Standard, unencrypted web traffic.
*   **Port 443 (HTTPS):** Secure, encrypted web traffic.
*   **Port 22 (SSH):** Secure Shell, used by administrators to log into Linux servers remotely.
*   **Port 3389 (RDP):** Remote Desktop Protocol, used to remotely control Windows desktops and servers.
*   **Port 53 (DNS):** Domain Name System, used to translate domain names into IP addresses.

When a port is active and accepting connections, security analysts say that port is **Open**. If no software is listening on that port, it is **Closed**. If a firewall blocks access to the port entirely so no answer comes back, it is **Filtered**.

---

## What is a Port Scan?

A **port scan** is a automated process where one machine sends requests to a range of port numbers on a target computer to see which ports respond. 

Instead of visiting a web server on port 443 like a normal user, a scanner might test ports 21, 22, 23, 80, 443, 3389, and thousands of others in rapid succession. 

The goal for an attacker is simple: find out what services are listening. If port 3389 (RDP) is open to the internet, the attacker knows they can try to brute-force a Windows password. If port 22 (SSH) is open, they might check if the SSH server is running an outdated, vulnerable version of software.

---

## How Port Scanning Works: The TCP Handshake

Most reliable internet traffic relies on a protocol called **TCP (Transmission Control Protocol)**. To establish a connection, TCP uses a three-step greeting known as the **TCP Three-Way Handshake**:

1.  **SYN (Synchronize):** The client sends a packet asking, *"Can we start a connection on port X?"*
2.  **SYN-ACK (Synchronize-Acknowledge):** If the port is open, the server responds, *"Yes, I am listening on port X. Let's talk."*
3.  **ACK (Acknowledge):** The client responds, *"Got it, starting data transmission now."*

If the port is closed, the server replies with a **RST (Reset)** packet, meaning *"Nobody is listening here."*

```
Client                              Server
  |                                   |
  | -------- 1. SYN Packet ---------> |  (Is port 80 open?)
  |                                   |
  | <------ 2. SYN-ACK Packet ------- |  (Yes, port 80 is open)
  |                                   |
  | -------- 3. ACK Packet ---------> |  (Connection established)
  |                                   |
```

### Common Scanning Methods

Attackers use different techniques depending on how fast or quiet they want to be:

*   **Full TCP Connect Scan:** The scanning machine completes all three steps of the handshake. This is accurate, but because a full connection is made, the application on the server usually logs the connection.
*   **SYN Stealth Scan (Half-Open Scan):** The scanning machine sends a **SYN** packet. If the server replies with **SYN-ACK**, the scanner immediately sends a **RST** packet instead of the final **ACK**. The scanner now knows the port is open, but because the handshake was never finished, many basic applications won't log a full connection.

---

## How Security Analysts Spot Port Scans

While attackers try to hide their scans, port scanning generates a distinct pattern in network traffic logs. 

Normal network behavior involves a single machine connecting to one or two specific ports on a server (like browsing a web page over port 443). Scanning behavior looks very different: **one IP address attempting to connect to dozens or hundreds of different ports on a single host—or many hosts—in a very short time frame.**

### Looking at Network Logs

Below is a simplified example of firewall or router connection logs showing a port scan in progress.

```text
TIMESTAMP           SRC_IP          DST_IP          DST_PORT  ACTION  FLAGS
---------------------------------------------------------------------------
10:14:01.102341    192.168.1.105   10.0.0.15       21        DENY    SYN
10:14:01.104112    192.168.1.105   10.0.0.15       22        DENY    SYN
10:14:01.105890    192.168.1.105   10.0.0.15       23        DENY    SYN
10:14:01.107221    192.168.1.105   10.0.0.15       80        ALLOW   SYN-ACK
10:14:01.108933    192.168.1.105   10.0.0.15       135       DENY    SYN
10:14:01.110412    192.168.1.105   10.0.0.15       443       ALLOW   SYN-ACK
10:14:01.112004    192.168.1.105   10.0.0.15       3389      DENY    SYN
```

Notice the key indicators here:
1.  **Single Source IP:** All requests come from `192.168.1.105`.
2.  **Rapid Sequential Timestamps:** The requests occur milliseconds apart.
3.  **Multiple Destination Ports:** The source IP is probing ports 21, 22, 23, 80, 135, 443, and 3389 back-to-back.

When an intrusion detection system (IDS) or firewall sees a single IP address attempting to connect to a threshold of unique ports (e.g., more than 20 ports in under 10 seconds), it triggers a port scan alert.

---

## Why Port Scans Matter to Defenders

A port scan itself is not an exploit. It does not crash a system or steal data. However, it matters for two key reasons:

1.  **Early Warning Sign:** It acts as an early indicator of intent. If an unknown external IP scans your network, an attack or targeted probe may follow shortly after against whatever open ports were discovered.
2.  **Attack Surface Reduction:** Scanning your own network (authorized internal scanning) reveals what services are exposed so you can close unnecessary ports before an adversary finds them.

---

## Practical Defensive Steps

If you are defending a home network, small office, or corporate network, here are practical ways to address port scanning:

### 1. Close Unnecessary Services
If a server does not explicitly need a service running, turn it off. If a Windows server does not need remote management exposed, disable RDP. Fewer open ports mean fewer potential entry points.

### 2. Restrict Access with Firewalls
Use firewall rules to limit *who* can connect to sensitive ports. For example, SSH (Port 22) should never be exposed to the entire public internet. Restrict access so only specific, trusted IP addresses (like a administrator's VPN) can reach port 22.

### 3. Account for Authorized Scanners
Security teams frequently run internal vulnerability scanners (like Nessus or OpenVAS) to audit their own networks. A common beginner mistake in security operations is treating every port scan alert as a malicious attack. Always check whether the scanning IP belongs to an authorized internal security tool before escalating an incident.

---

## Summary

Port scanning is the network equivalent of someone walking down a street and checking door handles to see which ones are unlocked. By understanding how TCP connections are established and identifying high-volume probes in network logs, defenders can spot reconnaissance early, tighten firewall rules, and close unnecessary entry points before an attacker takes the next step.
