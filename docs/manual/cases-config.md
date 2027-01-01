---
title: Case settings
purpose: The rules for investigations. When VEYRS opens a case itself, how much time people have, and who gets a message.
version: current
status: Verified
---

# Case settings

> **Where to find it:** Settings › Policies & automation › Cases
>
> **Who can use it:** only administrators can change these settings.
>
> **If you do not see it:** an administrator turns on *Case management* in [Settings › Modules](admin-modules.md).

![The settings for cases](img/cases-config.webp)

1. **Put new alerts into an open case….** VEYRS groups alerts about the same person or computer. It opens a case if there is none.
2. **Within.** How long after the last activity an alert still joins the case, in seconds. 3600 is one hour.
3. **From severity.** Less serious alerts do not make a case.
4. **Deadlines (minutes).** The time to take a case and the time to resolve it.
5. **Review policy and notifications.** Which cases need a review, and who gets a message.

## What it is for

These rules decide how much work your team gets and how fast it must react. Talk to the team before you change them. A time limit that nobody can keep does not help.

## Change the time limits

1. Open **Settings › Policies & automation › Cases**.
2. Go to **Deadlines (minutes)**.
3. Write the minutes for each severity. 60 is one hour and 1440 is one day.
4. Click **Save**.

## Get fewer automatic cases

1. Choose a higher value in **From severity**, for example *High*.
2. Remove entity types that you do not need. An address of a large network can put too much together.
3. Click **Save**.

## The usual time limits

| Severity | Take it within | Resolve it within |
|---|---|---|
| **Critical** | 15 minutes | 4 hours |
| **High** | 1 hour | 1 day |
| **Medium** | 4 hours | 3 days |
| **Low** | 1 day | 7 days |
| **Informational** | 2 days | 14 days |

## If something does not look right

| You see | Do this |
|---|---|
| You cannot change anything | You are not an administrator |
| Alerts that do not belong together are in one case | Make **Within** shorter |
| One attack makes many cases | Make **Within** longer |
| Nobody gets a message | Check the tick boxes for notifications here. Then look at [Notifications](notifications.md) |
