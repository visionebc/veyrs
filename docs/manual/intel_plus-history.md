---
title: Intelligence changes
purpose: What changed about each security hole, for example a new attack program or a new fix.
version: current
status: Verified
---

# Intelligence changes

> **Where to find it:** Intelligence › Intelligence changes
>
> **Who can use it:** roles that can read intelligence, for example *Security Manager* or *SOC Analyst*.

![The list of changes](img/intel_plus-history.webp)

1. **The kind of change.** Choose one to see only those changes.
2. **Recorded.** When VEYRS learned it. The newest is at the top.
3. **The CVE.** Click it to see its [complete timeline](intel_plus-cve.md).
4. **Change.** What is new.
5. **Happened.** When it happened in the real world.

## What it is for

A hole that was harmless last week can be dangerous today, because somebody published a way to attack it. This list shows those moments. Read it once a day or once a week to see if an old problem became urgent.

> [!TIP]
> **Recorded** and **Happened** are often different. A thing can happen on Monday, and VEYRS learns it on Tuesday.

## See which holes became more dangerous

1. Open **Intelligence › Intelligence changes**.
2. In the filter, choose *exploitation reported*. An **exploit** is a program or a method that uses a hole.
3. Click a CVE that you do not know yet.
4. On its page, click **CVE detail**. There you see if your devices have it.
5. Repeat with *kev added* and *exploit published*.

## See which fixes are new

1. In the filter, choose *patch available*. A **patch** is the update that closes a hole.
2. Click a CVE to see its dates.
3. Tell the team that takes care of the product.

## What the changes mean

| Change | Meaning | How urgent |
|---|---|---|
| **exploitation reported** | Somebody was attacked with this hole | Very urgent |
| **kev added** | It is now on the public list of holes in use | Very urgent |
| **exploit published** | A way to attack is public | Urgent |
| **malicious package** | A piece of software was made to do harm | Very urgent if you use it |
| **cvss changed** | The general score went up or down | Look at it |
| **advisory published** | The maker wrote about it | Read it |
| **patch available** | There is a fix | Plan the update |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Choose **All changes** in the filter. If it is still empty, look at [Sources health](intel_plus.md) |
| An old change is missing | The list shows the newest 300. Open the CVE to see all of its dates |
| A change has no date in **Happened** | The source did not say when it happened |
