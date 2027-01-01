---
title: One CVE
purpose: Everything VEYRS knows about one security hole, with the devices that have it.
version: current
status: Verified
---

# One CVE

> **Where to find it:** Intelligence › Threat Intel, then click a CVE
>
> **Who can use it:** everybody who can read vulnerabilities. The **Analyse** button needs the right to use the AI assistant, for example *Security Engineer* or *SOC Analyst*.

![The top of the page of one CVE](img/intel-item.webp)

1. **Analyse.** Ask the AI assistant to explain this hole. The answer appears at the bottom of the page.
2. **CVSS.** How bad the hole is in general, from 0 to 10.
3. **EPSS.** The chance that somebody uses it in the next 30 days.
4. **Known exploited.** *Yes* means criminals use it right now.
5. **Your exposure.** How many of your devices have it, and how many of them the internet can reach.
6. **Affected products.** The programs and versions with this hole.

## What it is for

This page answers two questions: *how dangerous is this hole?* and *where do we have it?* Read it before you decide what to fix, or when somebody asks you about a CVE. You do not change anything here.

## Find the devices to fix

![The lower part of the page: devices, advisories and tickets](img/intel-item-assets.webp)

1. **The device.** Click its name to open it in the inventory.
2. **State.** How far the work is.
3. **SLA due.** The last day to fix it.
4. **open.** Click it to open the finding of this device.

Follow these steps:

1. Scroll down to **Affected assets**.
2. Start with the device that has the highest **Risk**.
3. Click **open** in its line. The finding opens.
4. Read what to do there. See [One finding](findings-item.md).

## Understand the hole

1. Read **Description**. It is the official text.
2. Under **Weakness**, click the CWE number. A **CWE** is the type of mistake behind the hole.
3. Under **References**, open the page of the maker of the product.
4. Look at **Exploitability timeline**. It shows when attacks started. Click **Full timeline** for the [complete story](intel_plus-cve.md).

> [!NOTE]
> The websites under **References** do not belong to VEYRS. Some of them explain how to attack. Open them with care.

## What the parts of the page mean

| Part | Meaning |
|---|---|
| **EPSS history** | How the chance of an attack changed with time |
| **Affected assets** | Your devices with an open finding for this hole |
| **Vendor advisories** | Notices of the maker that somebody added. See [Vendor advisories](advisories.md) |
| **Tickets** | The work orders for this hole. See [Tickets](tickets.md) |
| **Exploitability timeline** | The important dates, in order |

## If something does not look right

| You see | Do this |
|---|---|
| **CVSS** or **EPSS** shows a line instead of a number | Look at the same CVE in the list of [Threat Intel](intel.md) |
| "No product mapping" | Read **Description** to see which versions have the hole |
| No device in **Affected assets**, but you use the product | Check that the version is known in the [Inventory](assets.md) |
| No **Analyse** button | Your role cannot use the AI assistant. Ask an administrator |
