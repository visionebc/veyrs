---
title: Alerts
purpose: The list of alarms. Each line is something suspicious that a person has to check.
version: current
status: Verified
---

# Alerts

> **Where to find it:** Security operations › Alerts
>
> **Who can use it:** everybody who can read alerts. *SOC Analyst* and *Detection Engineer* can also change them.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![The open alerts of one person](img/detection.webp)

1. **Status.** *Open* shows everything that is not finished.
2. **Assignee.** *Me* shows your own alerts. *Unassigned* shows alerts that nobody has.
3. **Alert.** The number and what happened. Click it to open the page of the alert.
4. **Status.** How far the work is. *In a case* means that it is part of an investigation.
5. **Entities.** The people, computers and addresses in the alert.
6. **Count.** How often it happened. The same alarm again does not make a new line.

## What it is for

VEYRS looks at the events all day. When something looks like an attack, it makes an **alert**. Start your day here. Take the critical ones first, then the high ones.

## Take the next alert

1. Open **Security operations › Alerts**.
2. Choose **Unassigned** in **Assignee** and click **Apply**.
3. Click the first critical alert.
4. Click **Assign to me**. Now everybody knows that you work on it.
5. Read it and decide. See [One alert](detection-alert.md).

## Close many alerts together

1. Tick the boxes at the left of the lines.
2. Click **Acknowledge** if you only want to say "I have seen them".
3. Click **Close…** if they are finished. Choose a **Resolution** and write a note.

## What the states mean

| Status | Meaning |
|---|---|
| **New** | Nobody looked at it yet |
| **Acknowledged** | Somebody has seen it |
| **Investigating** | Somebody works on it |
| **Escalated** | It is part of a case |
| **Resolved** | There is an answer |
| **Closed** | Finished |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Choose **Anyone** in **Assignee** and **Any** in **Severity**. Then click **Apply** |
| No alert for many days | Look at [Sources health](event-sources.md) and at **Running** in [Detection rules](detection-rules.md) |
| The same false alarm every day | Tell VEYRS to ignore it in [Suppressions and exceptions](detection-tuning.md) |
| There are no tick boxes | Your role can only read. Ask an administrator |
