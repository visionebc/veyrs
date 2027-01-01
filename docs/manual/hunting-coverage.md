---
title: ATT&CK coverage
purpose: A map of the known attack methods. The colours show which ones you watch, and which ones nobody looks at.
version: current
status: Verified
---

# ATT&CK coverage

> **Where to find it:** Security operations › Threat hunting › ATT&CK coverage
>
> **Who can use it:** everybody who can read hunts, for example *Security Manager* or *SOC Analyst*.
>
> **If you do not see it:** an administrator turns on *Threat hunting* in [Settings › Modules](admin-modules.md).

![The map of the attack methods](img/hunting-coverage.webp)

1. **Gaps.** How many methods nobody looks at. The other numbers show the methods on the map, those with an alarm and those with a finished hunt.
2. **The colours.** What each colour means.
3. **One method.** Click it to see the hunts for this method.

## What it is for

**ATT&CK** is a public list of the methods that attackers use. Each column is one step of an attack, and each box is one method. This map answers one question: *where are we blind?* Use it to choose your next hunt or your next alarm.

> [!TIP]
> Nobody covers the whole map. Begin with the columns **Initial Access** and **Credential Access**. There you can stop an attack early.

## Choose your next hunt

1. Open **Security operations › Threat hunting › ATT&CK coverage**.
2. Find a white box in a column that is important for you.
3. Remember its number, for example T1566.
4. Click the box. The list of hunts opens for this number.
5. If the list is empty, click **New hunt** and write the number in **ATT&CK techniques**.

Come back later. The box has a new colour when somebody has worked on it.

## What the colours mean

| Colour | Meaning |
|---|---|
| **Detection deployed** | An alarm for this method is on |
| **Hunted** | Somebody searched for it and finished |
| **Hunt in progress** | A hunt for it exists, but it is not finished |
| **Gap** | White. Nothing covers this method yet |

## If something does not look right

| You see | Do this |
|---|---|
| Almost everything is white | This is normal at the beginning. Turn on some [detection rules](detection-rules.md) |
| Your hunt gives no colour | Write the number of the method in the hunt. Without it, the map does not know |
| You do not see all the columns | Move the map to the right |
