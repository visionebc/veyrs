---
title: Entity risk
purpose: A list of people, computers and addresses, with the most suspicious first. It adds up many small signs that say little alone.
version: current
status: Verified
---

# Entity risk

> **Where to find it:** Security operations › Entity risk
>
> **Who can use it:** everybody who can read events, such as *SOC Analyst*. You only read here.
>
> **If you do not see it:** an administrator turns on *Security events* in [Settings › Modules](admin-modules.md).

![People, computers and addresses with the highest score](img/entity-risk.webp)

1. **Entity type.** Show only users, only hosts, only addresses, and so on.
2. **Search entities.** Type a part of a name, then click **Apply**.
3. **The name.** Click it to see why the score is high.
4. **Score.** The sum of all signs. The small mark on the bar is the limit.
5. **Status.** *Above threshold* means that somebody must look at it.
6. **Observations.** How many signs VEYRS counted.

## What it is for

An **entity** is a person, a computer, an address or another thing that VEYRS watches. One wrong password means nothing. A wrong password, a sign-in at night and a new administrator together mean a lot. Use this screen to choose where to look first.

> [!TIP]
> Old signs lose weight. As a rule, points lose half of their value in 24 hours. A quiet entity goes down again without any work from you.

## Look at the worst entity

1. Open **Security operations › Entity risk**.
2. Choose **User** in **Entity type** and click **Apply**.
3. Look at the first line. It has the highest **Score**.
4. Click the name. The page [One entity](entity-risk-item.md) shows the reasons.
5. Look for the alert about this entity in [Alerts](detection.md).

## What the columns mean

| Column | Meaning |
|---|---|
| **Entity** | The type and the name |
| **Score** | The points of today. Higher is worse |
| **Threshold** | The limit for this type of entity |
| **Status** | Above or below the limit |
| **Observations** | The number of signs |
| **Sources** | How many different rules or functions gave points. Many sources are more serious than one |
| **Techniques** | The attack methods, with the public number of the ATT&CK list |
| **Last observation** | When the last sign came |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | No rule gave points yet. Check that rules run in [Detection rules](detection-rules.md) |
| A test computer is always at the top | Add an exception in [Suppressions and exceptions](detection-tuning.md) |
| Many entities are above the limit | An administrator can raise the limit in [Security events](events-config.md) |
| The last column is not visible | Make the window wider or move the table to the side |
