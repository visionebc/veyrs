---
title: Scanning
purpose: One switch: may VEYRS test your devices itself, or does it only receive the results of other scanners?
version: current
status: Verified
---

# Scanning

> **Where to find it:** Settings › Data intake › Scanning
>
> **Who can use it:** only an administrator can change it.

![The switch for active scanning](img/admin-scanning.webp)

1. **The state of today.** Here active scanning is on.
2. **Last changed and Reason.** Who changed it, and why. Empty if nobody ever did.
3. **Turn active scanning off.** The switch.
4. **With scanning off.** What stops and what still works.

## What it is for

A **scan** is a test over the network: a program asks a device questions and looks for known holes. Some companies do not want a second scanner in their network, because they already have one. With this switch VEYRS stops all its own scans. It still receives and manages the results of the others.

## Turn scanning off

1. Open **Settings › Data intake › Scanning**.
2. Click **Turn active scanning off**.
3. Write the **Reason**, for example "We already use another scanner".
4. Leave the box ticked that cancels the waiting scans.
5. Click **Turn off**.

No new scan starts. A scan that is running now may finish and send its result. The page [Vulnerability scanner](scanner.md) leaves the menu.

> [!WARNING]
> After this, VEYRS does not find anything by scanning. Make sure that another scanner sends its reports. See [Data sources](integrations.md).

## Turn scanning on again

1. Click **Turn active scanning back on**.
2. Write a **Reason** if you like and click **Turn on**.
3. Go to [Scanning agents](admin-agents.md) and check that an agent is not *Offline*.

## What stops and what still works

| When scanning is off | |
|---|---|
| Start a new scan | Stops |
| Add a new scanning agent | Stops |
| Import the report of another scanner | Works |
| Servers that report their installed programs | Works |
| Compare programs with the list of known holes | Works |

## If something does not look right

| You see | Do this |
|---|---|
| **Vulnerability scanner** is not in the menu | Scanning is off. Turn it on here |
| Scanning is on, but no scan starts | You need an agent. See [Scanning agents](admin-agents.md) |
| You cannot click the switch | You are not an administrator. Ask one |
