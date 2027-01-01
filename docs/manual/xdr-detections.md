---
title: XDR detections
purpose: The suspicious patterns of the last 7 days, sorted by the kind of attack step.
version: current
status: Verified
---

# XDR detections

> **Where to find it:** Security operations › XDR detections
>
> **Who can use it:** everybody who can read XDR, such as *SOC Analyst*. You only read here.
>
> **If you do not see it:** an administrator turns on *XDR* in [Settings › Modules](admin-modules.md).

![The detections of the last 7 days](img/xdr-detections.webp)

1. **The tabs.** One for each kind of attack step. **All** shows everything.
2. **Severity.** How serious it is, with a number up to 100.
3. **Entity.** The person, computer or address.
4. **Hits.** How many signs belong to it.
5. **Show.** Opens the signs behind the detection.

## What it is for

Here you see single steps of an attack, before they become a whole chain. Use a tab when you look for one thing, for example *did somebody move from server to server?*

## Check a detection

1. Open **Security operations › XDR detections**.
2. Click a tab, for example **Lateral movement**.
3. Click **Show** at the end of the line. A window lists the signs.
4. Check the times and the names. Is this normal work?
5. If it is not, look for the alert in [Alerts](detection.md). Each detection also makes an alert when *Detection and alerts* is on.

## What the tabs mean

| Tab | What VEYRS saw |
|---|---|
| **Suspicious process** | A program that attackers often use |
| **Lateral movement** | One account signs in to several computers in a short time |
| **Privilege escalation** | Somebody got more rights |
| **Suspicious authentication** | Many wrong passwords, then a sign-in that worked |
| **Abnormal connection** | A connection that is not normal |
| **Endpoint compromise** | Several bad signs on one computer |
| **Cloud anomaly** | Something unusual in the cloud |

## If something does not look right

| You see | Do this |
|---|---|
| A tab is empty | Nothing of this kind happened in 7 days |
| An administrator is in **Lateral movement** every day | It is probably normal work. An administrator can change the limits in [XDR connectors](xdr-config.md) |
| You need something older than 7 days | Look in [Alerts](detection.md) |
