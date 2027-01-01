---
title: One account
purpose: Everything about one account: its rights, where they come from, and its weak points.
version: current
status: Verified
---

# One account

> **Where to find it:** Exposure management › Identity exposure › Principals, then click a name
>
> **Who can use it:** *SOC Analyst*, *Security Engineer* and *Security Manager* can read it. **Resolve** and **Accept** need a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Identity exposure* in [Settings › Modules](admin-modules.md).

![The page of the backup account](img/identity-principals-item.webp)

1. **Exposure score.** The danger from 0 to 100. Next to it: the last sign-in and the age of the password.
2. **Why this score.** Each reason and the points it adds.
3. **Attributes.** The technical names and settings of the account.
4. **Detections.** The weak points of this account.
5. **Member of (all levels).** All groups, also the ones it gets through another group.

## What it is for

Use this page to decide what to change on one account. Every point of the score has a reason. Take one reason away and the score goes down.

## Lower the score

1. Read **Why this score** from the top. The biggest number helps most.
2. Read **Privileged because**. It names the group that gives the rights.
3. Ask the administrator of the directory to make the change there. For example: remove the account from the group, or set a new long password.
4. Wait for the next collection, or click **Collect now** in [Identity directories](identity-config.md).

> [!WARNING]
> A program can stop when you change its account. Ask its owner before you change a **Service** account.

## What the reasons mean

| Reason | In simple words |
|---|---|
| **privileged membership** | It is in a group with special rights |
| **kerberoastable** | Every user can take a locked copy of its password and try to open it at home. A long password helps |
| **password never expires** | The password is never changed. A stolen one works for ever |
| **password unchanged for … days** | The password is old |
| **privileged service account** | A program has special rights and its password is stored somewhere |

## If something does not look right

| You see | Do this |
|---|---|
| Rights that you do not understand | Look at **Path** in **Member of (all levels)**. It shows the way from group to group |
| You repaired it, but nothing changed | The directory was not read again. Click **Collect now** |
| **No members** | Normal for a person. Only groups have members |
