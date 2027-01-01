---
title: Quick pivot
purpose: Search one address, name, file or person in all the records at once, and see if it is a known danger.
version: current
status: Verified
---

# Quick pivot

> **Where to find it:** Security operations › Threat hunting › Quick pivot
>
> **Who can use it:** everybody who can read hunts, for example *SOC Analyst* or *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Threat hunting* in [Settings › Modules](admin-modules.md).

![The search for one address](img/hunting-pivot.webp)

1. **What it is.** An IP address, a domain, a file, a user, an e-mail address or a computer. **Any indicator (detect)** finds out by itself.
2. **The value.** Paste it here.
3. **Pivot.** Search now, in the time chosen on the left.
4. **Summary.** How often each kind of record contains it, on how many computers, and the first and last time.
5. **Known threat.** VEYRS already knows this value as dangerous. The number is how sure it is, up to 100.
6. **Events.** The records, the newest first.

## What it is for

Somebody sends you an address and asks: *did we see this?* This page answers in one step. You do not need to know the search language. You see if the value was here, when, and which computers it touched.

> [!TIP]
> To **pivot** means to go from one fact to the next. You find an address, then the computer it touched, then the person who used that computer.

## Check a suspicious address

1. Open **Security operations › Threat hunting › Quick pivot**.
2. Choose **IP address** in the first list.
3. Paste the address.
4. Choose **Last 7 days** or a longer time.
5. Click **Pivot**.
6. Read the first line of **Summary**. **Known threat** means danger. **No active indicator** means that VEYRS has no bad information about it.
7. Look at **HOST.NAME** and **USER.NAME** in **Events**. They tell you which computer and which person to check next.

If you find something bad, start a [hunt](hunting.md) and keep the proof there.

## What the columns of the summary mean

| Column | Meaning |
|---|---|
| **event.dataset** | Where the records come from, for example a firewall |
| **events** | How many records contain the value |
| **hosts** | How many different computers |
| **users** | How many different people |
| **first_seen**, **last_seen** | The first and the last time, in UTC |

## If something does not look right

| You see | Do this |
|---|---|
| No records | Choose a longer time. Check that you copied the whole value |
| **No active indicator** | It does not mean that the address is good. It means that no list of yours names it |
| **Threat intelligence is off: no indicator check.** | An administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md) |
