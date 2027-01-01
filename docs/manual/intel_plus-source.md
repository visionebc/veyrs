---
title: One source
purpose: The state, the settings and the last runs of one source of security information.
version: current
status: Verified
---

# One source

> **Where to find it:** Intelligence › Sources health, then click a source
>
> **Who can use it:** roles that can read intelligence. Only the administrator of the whole VEYRS installation changes the settings or starts a run.

![The page of a source that fails](img/intel_plus-source.webp)

1. **Sync now.** Read the source again without waiting for its turn.
2. **Last success.** The last time it worked. The data you have is from that moment.
3. **Success rate.** How many runs worked in the last 30 days.
4. **Last error.** What went wrong the last time.
5. **Enabled.** Remove the mark to stop reading this source.
6. **Interval.** The minutes between two runs. The shortest is 60, the longest is 43200 (30 days).

## What it is for

Open this page when a source has a problem in [Sources health](intel_plus.md). It tells you since when it fails and why. An administrator can repair it here.

## Try the source again

1. Click **Sync now**.
2. Wait about one minute.
3. Open the page again and look at the first line of **Recent runs**.
4. If the new run worked, the problem is solved.

## Enter the key of a source

Some sources give their data only to people with a key. A **key** is a long secret text, like a password. You get it on the website of the source.

1. Find **Credential**. It only appears for sources that use a key.
2. Paste the key in **New value**.
3. Click **Store**. VEYRS keeps it hidden and never shows it again.
4. Click **Sync now** to test it.

> [!WARNING]
> **Clear** deletes the stored key. If the source needs one, it stops working until you store a key again.

## Change how often it runs

1. Write the minutes in **Interval**. For example, 1440 is one day.
2. Click **Save**.

Leave **Options** as it is, unless the support tells you to change it.

## What you see on the page

| Part | Meaning |
|---|---|
| **Status** | The state now, the last success and the last error |
| **Configuration** | On or off, and how often |
| **Credential** | The key, if this source uses one |
| **Recent runs** | The last runs, the newest first |

## If something does not look right

| You see | Do this |
|---|---|
| The error speaks about a limit or "too many requests" | Wait some hours, or make the interval longer |
| The error speaks about access or a key | Get a new key and store it |
| The next run is later than the interval says | Normal after an error. VEYRS waits longer each time, so it does not disturb the source |
| You cannot change anything | Your role can only read. Ask the administrator of VEYRS |
