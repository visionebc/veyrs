---
title: Threat objects
purpose: The attackers, campaigns and bad programs that VEYRS knows. They explain who is behind an address or a file.
version: current
status: Verified
---

# Threat objects

> **Where to find it:** Security operations › Threat intelligence › Threat objects
>
> **Who can use it:** *Security Manager* can read. *SOC Analyst* and *Detection Engineer* can add and change.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![The list of threat objects](img/tip-objects.webp)

1. **Add object.** Write down a new attacker, campaign or program.
2. **Type.** Show only one kind.
3. **A name.** Click it to open [One threat object](tip-object.md).
4. **Confidence.** How sure the information is, from 0 to 100.

## What it is for

An [indicator](tip.md) is a trace, for example an address. An **object** is the story behind it: who does it, with which tool, and in which campaign. Open this page when an alarm names a group and you want to know more. The answer helps you to know what they do next.

## Find a group or a program

1. Open **Security operations › Threat intelligence › Threat objects**.
2. Write a part of the name in the search box.
3. Choose a **Type** if the list is long.
4. Click **Apply**.
5. Click the name.

## Add an object

1. Click **Add object**.
2. Choose the **Type** and write the **Name**.
3. Write other names of the same group in **Aliases**. Many groups have several names.
4. Write what you know in **Description**.
5. Click **Add**.
6. Open the new object and connect it with others. See [One threat object](tip-object.md).

Most objects arrive together with the indicators, from [feeds](tip-feeds.md) or from a file.

## What the types mean

| Type | Meaning |
|---|---|
| **threat-actor** | The person or the group that attacks |
| **intrusion-set** | Several attacks that look like the work of one group |
| **campaign** | A series of attacks with one goal, in one period |
| **malware** | A bad program |
| **tool** | A normal program that attackers also use |
| **attack-pattern** | A method of attack |
| **infrastructure** | Servers and names that the attackers use |
| **vulnerability** | A weak point in a program |
| **report** | A document about one of these |

## If something does not look right

| You see | Do this |
|---|---|
| The same group appears twice | Two sources use different names. Open both and add the relationship *related-to* |
| The list is empty | No source has sent an object yet. Check [Feeds](tip-feeds.md) or import a file on [Indicators](tip.md) |
