---
title: Behaviour analytics settings
purpose: How long VEYRS learns, how different something must be, and when it makes an alert.
version: current
status: Verified
---

# Behaviour analytics settings

> **Where to find it:** Settings › Policies & automation › Behaviour analytics
>
> **Who can use it:** only an *Organization Administrator* can change them.
>
> **If you do not see it:** an administrator turns on *User and entity behaviour analytics* in [Settings › Modules](admin-modules.md).

![The settings of behaviour analytics](img/ueba-settings.webp)

1. **Run now.** Look for unusual behaviour now, without waiting for the next hour.
2. **Rebuild baselines now.** Learn again what is normal, from the records.
3. **Minimum history (days).** How long VEYRS watches before it says what is normal.
4. **Raise alerts for.** How serious something must be to make an alert.
5. **Service account name patterns.** How the names of your technical accounts look, for example `svc_*`.
6. **Save.** Nothing changes before you click it.

## What it is for

The normal values are good for most companies. Open this page if you get too many warnings, or if you want alerts for the serious ones.

## Get an alert for serious things

1. Open **Settings › Policies & automation › Behaviour analytics**.
2. Choose **Confirmed malicious** in **Raise alerts for**.
3. Click **Save**.

The alerts then appear in [Detection](detection.md). With **Suspicious and above** you get more of them.

## Get fewer warnings

1. Raise **Anomaly from robust z** a little, for example from 3.5 to 4.
2. Click **Save**, and look at the list again after some days.

**Robust z** is a number for "how far from normal". A higher limit means fewer warnings.

## What the other fields mean

| Field | Meaning |
|---|---|
| **Baseline window (weeks)** | How many weeks VEYRS looks back to learn |
| **Minimum samples per hour of week** | How often it must see the same hour before it judges |
| **Suspicious from robust z** | From this number on, it is called suspicious |
| **Detect in the last (hours)** | How far back each run looks |
| **First run looks back (days)** | How far back the very first run looks |
| **Asset tags that mark a sensitive system** | Computers with these marks are important |
| **Detectors** | Remove the tick to switch one kind off |

## If something does not look right

| You see | Do this |
|---|---|
| **New geography** never finds anything | Your records do not say the country. The page tells you this too |
| **Not run yet.** | Click **Run now** |
| Strange results after a big change | Click **Rebuild baselines now** when the new situation is normal |
