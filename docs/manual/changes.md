---
title: Recent changes
purpose: Shows which findings were closed or came back, and why.
version: current
status: Verified
---

# Recent changes

> **Where to find it:** Work › Recent changes
>
> **Who can use it:** everybody who can read findings.

![The list of recent changes](img/changes.webp)

1. **Filters.** Choose closed or reopened findings, one cause, and the period.
2. **Finding.** The problem and the device. Click it to open the [finding](findings-item.md).
3. **Change.** The state before and the state after.
4. **Cause.** Why the state changed.
5. **Evidence.** The proof in one sentence, with the note that the person wrote.

## What it is for

Yesterday the list had 60 findings, and today it has 48. This screen tells you why. Use it before a meeting, or when a problem that was repaired is suddenly back. A **finding** is one security problem on one device.

This screen only shows information. You cannot change anything here.

## Find out why a problem came back

1. Open **Work › Recent changes**.
2. In the first list choose **Reopened**.
3. In the last list choose the period, for example **Last 7 days**. The list changes at once.
4. Read **Cause** and **Evidence**.
5. Click the name in **Finding** to open it and give the work to somebody.

## Show what the team repaired this month

1. In the first list choose **Closed**.
2. In the last list choose **Last 30 days**.
3. Read the column **By** to see who did it.

## What the causes mean

| Cause | Meaning |
|---|---|
| **Operator action** | A person changed the state |
| **Ticket resolved in VEYRS** | Somebody finished the ticket, and the finding followed |
| **Ticket closed in external system** | The same, but in the ticket system of your company outside VEYRS |
| **Verification passed**, **Verification failed** | The check after the repair was good, or the problem was still there |
| **Installed version changed** | The device has a new version that is not affected |
| **Correlation engine** | VEYRS compared the installed versions with the known holes again |
| **Absent from re-import** | The last scan does not find the problem any more |
| **Seen again by a scan** | The scan finds the problem again |
| **Risk acceptance expired** | The date of an accepted risk has passed, so the finding is back |
| **Asset removed** | The device is no longer in the inventory |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Choose **Any cause** and **Last 90 days** |
| A repaired finding is back with **Correlation engine** | The inventory still has the old version. Correct it in [Inventory](assets.md) |
| **Cause not recorded** | The reason was not saved at that time. Open the finding and read its history |
