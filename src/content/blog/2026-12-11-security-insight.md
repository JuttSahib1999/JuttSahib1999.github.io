---
title: "Understanding Email Headers: How Security Analysts Trace Suspicious Emails"
description: "A beginner's guide to inspecting raw email headers to verify sender identity, trace routing paths, and detect email spoofing."
date: "2026-12-11"
tags: ["Cybersecurity", "Security Operations"]
category: "Cyber Security"
difficulty: "Beginner"
author: "Abdul Muqeet Tabraiz"
image: "/images/blog/2026-12-11-understanding-email-headers-how-security-analysts-trace-suspicious-emails.svg"
---

When a suspicious email reaches an inbox, the display name and subject line are often the first things a user notices. An email might claim to come from "IT Support" or your bank, asking you to click a link or reset a password. However, display names are easily faked. Anyone can configure an email client to display whatever name they choose.

To determine where an email actually originated and whether it can be trusted, security analysts look beneath the body of the message and inspect the raw email headers. Understanding how to read email headers is one of the most fundamental skills for anyone working in security operations.

## What Is an Email Header?

Every email consists of two main parts: the header and the body. The body contains the message text, images, and attachments that the user sees. The header contains metadata—information about the message that email servers use to route, authenticate, and deliver it.

Think of an email like physical postal mail:
* **The Email Body** is the letter inside the envelope.
* **The Email Header** is the envelope itself, complete with the recipient address, return address, and postmarks applied by each post office that handled it along the way.

Because email headers record every step of a message's journey, they provide the primary telemetry needed to investigate email-based threats like phishing, spoofing, and business email compromise (BEC).

---

## Essential Email Terminology

Before analyzing headers, it helps to understand a few core concepts and authentication standards.

### Email Spoofing
Email spoofing occurs when a sender falsifies the address details in an email header to make the message appear as though it originated from a trusted source. 

### Mail Transfer Agent (MTA)
An MTA is a software application or server that transfers electronic mail messages from one computer to another using the Simple Mail Transfer Protocol (SMTP). As an email travels across the internet, it typically passes through multiple MTAs.

### SPF (Sender Policy Framework)
SPF is an authentication method that allows a domain owner to publish a list of IP addresses or mail servers authorized to send email on their behalf. The domain owner publishes this list in their domain's DNS (Domain Name System) records. When a receiving mail server gets a message, it checks the IP address of the sending server against that DNS record.

### DKIM (DomainKeys Identified Mail)
DKIM provides a cryptographic signature attached to the email. The sending organization signs the message with a private key, and the receiving organization uses the domain's public key (published in DNS) to verify the signature. If the signature matches, it proves the email genuinely came from that domain and was not altered in transit.

### DMARC (Domain-based Message Authentication, Reporting, and Conformance)
DMARC builds on top of SPF and DKIM. It tells the receiving mail server what to do if an email fails both SPF and DKIM checks. A domain owner can specify a DMARC policy of `none` (monitor only), `quarantine` (send to spam folder), or `reject` (block the email entirely).

---

## Key Header Fields to Examine

When you open a raw email header, you will see dozens of lines of technical text. When triaging a suspicious message, focus on these primary fields:

### 1. `From:` vs. `Return-Path:`
* **`From:`**: This is the address visible to the end user in their email client. Attackers can easily spoof this header line.
* **`Return-Path:`**: Also known as the "envelope sender," this field specifies where bounce messages or delivery failure notifications should be sent. While this can also be spoofed, it often differs from the `From:` field in phishing attempts, revealing the attacker's actual infrastructure or automated mailer.

### 2. `Received:` Headers
Every time a Mail Transfer Agent (MTA) handles an email, it appends a new `Received:` header line at the **very top** of the existing headers. 

Because each server adds its entry to the top, **you read `Received:` headers from bottom to top** to trace the email chronologically:
* The **bottom-most** `Received:` header represents the original sending server.
* The **top-most** `Received:` header represents the final mail server that received the email on behalf of the recipient.

### 3. `Authentication-Results:`
Modern mail gateways evaluate SPF, DKIM, and DMARC upon arrival and summarize their findings in an `Authentication-Results:` header line. This gives defenders a quick snapshot of whether the message passed security checks.

---

## Practical Example: Deconstructing a Header Trace

Here is a simplified example of raw email headers from a phishing attempt pretending to come from a financial institution.

```text
Received: from mail.destination-company.com (10.0.0.5)
    by internal-inbox.local with SMTP;
    Thu, 11 Dec 2026 09:14:22 -0500
Received: from gateway.attacker-host.net (198.51.100.45)
    by mail.destination-company.com with ESMTP id abc123xyz;
    Thu, 11 Dec 2026 09:14:20 -0500
Authentication-Results: mail.destination-company.com;
    spf=fail (sender IP 198.51.100.45 is not authorized by domain of trustedbank.com);
    dkim=fail (no valid signature found);
    dmarc=fail (p=QUARANTINE) header.from=trustedbank.com
From: "Trusted Bank Support" <support@trustedbank.com>
To: "Employee" <employee@destination-company.com>
Subject: Urgent: Account Verification Required
Return-Path: <bounce@attacker-host.net>
Date: Thu, 11 Dec 2026 14:14:10 +0000
```

### Breaking Down the Analysis

1. **Check the `From:` line:**
   * The visible sender is `support@trustedbank.com`. To an end user, this looks legitimate.

2. **Check the `Return-Path:` line:**
   * The envelope sender is `bounce@attacker-host.net`. The mismatch between `trustedbank.com` and `attacker-host.net` is an immediate red flag.

3. **Trace the `Received:` headers (bottom to top):**
   * The lowest `Received:` line shows the message entered the destination organization via `198.51.100.45` (`gateway.attacker-host.net`).
   * The server claiming to send email for `trustedbank.com` is actually hosted on infrastructure owned by `attacker-host.net`.

4. **Review `Authentication-Results:`:**
   * **SPF:** `fail`. The IP address `198.51.100.45` is not listed in the SPF record for `trustedbank.com`.
   * **DKIM:** `fail`. There was no valid cryptographic signature from `trustedbank.com`.
   * **DMARC:** `fail`. Because both SPF and DKIM failed, DMARC failed as well.

Based on this telemetry, an analyst can confidently classify the email as a spoofed phishing attempt and take corrective actions, such as removing similar messages from user inboxes or blocking the sending IP `198.51.100.45`.

---

## How to Obtain Raw Email Headers

To analyze email headers, you must extract the raw message data from your email client:

* **Microsoft Outlook (Desktop):** Double-click the message to open it in its own window. Go to **File** > **Properties**. The headers appear in the **Internet headers** box at the bottom.
* **Microsoft Outlook (Web):** Open the message, click the three dots (`...`) in the top-right corner of the email pane, select **View**, and choose **View message details**.
* **Gmail:** Open the email, click the three vertical dots next to the reply button, and select **Show original**.

---

## Real-World Limitations and Edge Cases

While email header analysis is powerful, analysts should keep a few limitations in mind:

### 1. Compromised Legitimate Accounts
If an attacker gains access to a real employee's mailbox (via password spraying or session theft) and sends phishing internal messages, authentication checks like SPF and DKIM will **pass**. The email came from authorized infrastructure. In these cases, headers help confirm which specific account was compromised rather than proving spoofing.

### 2. Third-Party Mail Distributors
Many companies use third-party services (such as Salesforce, Mailchimp, or Zendesk) to send emails on their behalf. If these third parties are not properly configured in the domain's SPF record, legitimate business emails might fail authentication checks. 

### 3. Header Manipulation in Intermediate Hops
An attacker who controls an intermediate mail server can add misleading `Received:` headers to trick analysts into pointing the finger at someone else. Always look at the `Received:` header generated by **your own receiving mail gateway** first—that is the only hop you can completely trust.

---

## Summary

Display names and email text can easily be spoofed to deceive users, but raw email headers provide the ground truth about where a message originated. By learning to examine `Received:` chains, verify `Return-Path:` alignment, and interpret `Authentication-Results:`, security analysts can quickly validate sender legitimacy and defend their organization against email-based threats.
