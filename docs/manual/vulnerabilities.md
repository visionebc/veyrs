---
title: Vulnerabilities
purpose: The list of security holes that touch your devices. One line for each hole, not for each device.
version: current
status: Verified
---

# Vulnerabilities

> **Where to find it:** Work › Vulnerabilities
>
> **Who can use it:** everybody who can read vulnerabilities. You cannot change anything in the list.

![The list of vulnerabilities](img/vulnerabilities.webp)

1. **Filters.** Search for a CVE number or a name, or choose a severity.
2. **Title.** The name of the hole. Click the line to open [its page](vulnerabilities-item.md).
3. **EPSS and KEV.** How probable an attack is, and whether criminals already use the hole.
4. **Risk.** How dangerous it is for you, from 0 to 100. The highest number is at the top.

## What it is for

A **vulnerability** is a hole in a program that lets attackers in. One hole can touch many devices. This screen shows each hole once. Use it when the news talk about a hole and your boss asks: *do we have that?*

> [!TIP]
> Do you want to know what your team has to do? Use [Findings](findings.md). There, every device has its own line.

## Answer the question "are we affected?"

1. Open **Work › Vulnerabilities**.
2. Type the number from the news in **CVE or title**, for example *CVE-2024-6387*.
3. If a line appears, click it. The page shows all your devices with this hole.
4. If no line appears, VEYRS knows no device of yours with it.

## See the most dangerous holes

1. Choose **Critical** in **Severity**.
2. Click the title **Risk** to sort the list.
3. Look for the red mark **KEV**. Start with those.

## What the columns mean

| Column | Meaning |
|---|---|
| **Identifier** | The public number of the hole, called **CVE** |
| **Severity** | How bad the hole is in general |
| **CVSS** | The public score, from 0 to 10 |
| **EPSS** | The chance of an attack in the next 30 days |
| **KEV** | Criminals use this hole now |
| **Risk** | How dangerous it is for *your* devices |
| **State** | The state of the hole. It can also say on how many devices the risk was accepted |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | VEYRS does not know your programs yet. Start with [Inventory](assets.md) |
| *No title in feed* | The public list has no name for this hole. Click the line to read the description |
| **State** says *New*, but the team is working on it | Open the line. **Affected assets** shows the state of each device |
| You expected a CVE and it is missing | Check in the [Inventory](assets.md) that the program and its version are there |
