---
title: Sync schedule
purpose: Everything VEYRS reads by itself from other systems, in one list: how often, when it last worked and what is late.
version: current
status: Verified
---

# Sync schedule

> **Where to find it:** Settings › Platform › Sync schedule
>
> **Who can use it:** people who are not limited to one team. Each person sees only the lines they may read.

![The list of what is read automatically](img/admin-schedule.webp)

1. **Need attention.** How many lines have a problem. They are at the top of the list.
2. **Status.** Whether it works. If it failed, the reason is below.
3. **How often.** The time between two readings, and when the next one is.
4. **Last success.** The last time it worked.
5. **Edit and Logs.** *Edit* opens the page where you change it. *Logs* shows its history.

## What it is for

VEYRS reads lists of devices, news about security holes, scanners and ticket systems. If one of these stops, your data gets old and nobody notices. This page shows it in one look. Open it once a week, or when a list looks old.

## Check that everything is up to date

1. Open **Settings › Platform › Sync schedule**.
2. Look at the text next to the title. If it says that some lines need attention, look at the first lines.
3. Read the reason below **Failed**.
4. Click **Edit** in that line to repair it, for example with a new key.
5. Come back later. VEYRS tries again within about an hour.

## Change how often something is read

1. Click **Edit** in its line. The page of that connection opens.
2. Choose another time, for example **Every day**.
3. Save.

> [!TIP]
> Once a day is enough for most lists. The time counts from the last reading that worked.

## What the states mean

| State | Meaning |
|---|---|
| **On time** | All is well |
| **Not read yet** | It is new. Wait for the first reading |
| **Running** | VEYRS is reading it now |
| **Failed** | The last try did not work |
| **Late** | It should have been read already |
| **Not configured** | Something is missing, for example a key |
| **Only by hand** | VEYRS reads it only when somebody asks |
| **Off** | Somebody turned it off |

## If something does not look right

| You see | Do this |
|---|---|
| **Failed**: the key is not accepted | Ask for a new key in the other system. Enter it with **Edit** |
| **Failed**: the system did not answer | Check that it is on and that VEYRS may reach it. See [Settings › Network access](admin-network.md) |
| Many lines are **Late** at the same time | The problem is in VEYRS itself. Look at [Diagnostics](admin-diagnostics.md) |
| **Not configured**, and you do not need it | You can leave it. It does no harm |
