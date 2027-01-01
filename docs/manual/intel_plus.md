---
title: Sources health
purpose: Shows which sources of security information work, and which ones you cannot trust today.
version: current
status: Verified
---

# Sources health

> **Where to find it:** Intelligence › Sources health
>
> **Who can use it:** roles that can read intelligence, for example *Security Manager*, *Security Engineer* or *SOC Analyst*.

![The list of sources with their state](img/intel_plus.webp)

1. **Failing.** How many sources do not work now. The other numbers count the healthy, the old and the not configured ones.
2. **The source.** Click it to see its history and its settings. See [One source](intel_plus-source.md).
3. **Freshness.** How old the data is.
4. **Reliability.** How often the source worked in the last 30 days.
5. **Last error.** The last problem and when it happened. It can be an old problem that is already solved.

## What it is for

VEYRS reads several public sources. They tell it about attack programs, notices of makers and new fixes. If one stops, you do not notice it in the other screens. Look here once a week, or when a number surprises you.

## Check the sources

1. Open **Intelligence › Sources health**.
2. Look at **Failing** and **Stale**. If both are 0, you are done.
3. If not, find the line with *Failing* or *Stale*.
4. Read **Last error**.
5. Click the name of the source. There you see every run.

Below the list is **Recent intelligence changes**. Click **All changes** to open [Intelligence changes](intel_plus-history.md).

## What the states mean

| Word | Meaning |
|---|---|
| **OK** | The last run worked |
| **Failing** | The last run did not work |
| **Running** | VEYRS reads it at this moment |
| **Never run** | It is on, but the first run has not happened yet |
| **Not configured** | It needs a key first |
| **Disabled** | An administrator turned it off |
| **Fresh** | The data is as new as it should be |
| **Aging** | One or more turns were missed |
| **Stale** | The data is too old. Do not rely on it |
| **Every** | How often VEYRS reads the source |
| **Items** | How many records it gave |

## If something does not look right

| You see | Do this |
|---|---|
| A source is *Failing* since today | Wait. VEYRS tries again by itself, each time a little later |
| A source is *Failing* for days | Open it and read the errors. Then ask an administrator to check the network |
| *Not configured* | The source needs a key. An administrator enters it on the page of the source |
| Every source fails | VEYRS cannot reach the internet. See [Settings › Network access](admin-network.md) |
| You look for NVD, EPSS, KEV or CWE | Their runs are in [Threat intel feeds](feeds.md) |
