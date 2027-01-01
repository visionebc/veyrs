---
title: What VEYRS is
purpose: VEYRS in five minutes, for somebody who has never seen it.
version: current
status: Verified
---

# What VEYRS is

VEYRS helps your company to repair the security holes of its computers before a criminal uses them.

It does four things:

1. It keeps a **list of your devices**: servers, computers, firewalls and programs.
2. It finds the **security holes** of each device.
3. It decides which hole is the **most dangerous for you**, and puts it at the top.
4. It gives the work to a **person or a team**, with a date, and remembers what was done.

## An example

A web shop has a server with the program *Apache*. Somebody discovers a hole in that version of Apache.

| What happens | Where you see it |
|---|---|
| The hole gets a public number: CVE-2021-41773 | [Threat Intel](intel.md) |
| VEYRS sees that three of your servers have this version | [Inventory](assets.md) |
| It writes three lines of work, one for each server | [Findings](findings.md) |
| The Web Team gets a work order with a date | [Tickets](tickets.md) |
| The team installs the new version. The hole is closed | [One finding](findings-item.md) |
| The chart of the company gets better | [Dashboards](dashboard.md) |

Everything else in VEYRS helps with one of these steps.

## Who uses it

| You are | Start here |
|---|---|
| The person who repairs devices | [Tickets](tickets.md) and [Findings](findings.md) |
| The person responsible for a team | [Dashboards](dashboard.md) and [Findings](findings.md) |
| A manager | [Dashboards](dashboard.md) and [Report catalogue](dashboards-reports.md) |
| An auditor | [Compliance](compliance.md) and [Audit Log](audit.md) |
| A security analyst | [Alerts](detection.md) and [Cases](cases.md) |
| The administrator | [Settings](settings.md) |

## What VEYRS does not do

- It does not repair a device on its own. It tells you what to do, and a person does it.
- It does not replace your antivirus or your firewall.
- It does not know a device that nobody added. A device that is missing in the inventory is missing everywhere.

## What to read next

1. [Sign in](signin.md)
2. [Find your way around](around.md)
3. [Your first day](first-day.md)
4. [Words you will meet](words.md), when a word is new to you
