---
title: Controls of a finding
purpose: Which security rules one problem breaks, in all frameworks.
version: current
status: Verified
---

# Controls of a finding

> **Where to find it:** open [One control](grc-control.md), go to **Linked findings** and click **All controls**
>
> **Who can use it:** roles that can read governance. Linking needs a role such as *Compliance Officer*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The rules that belong to one finding](img/grc-finding.webp)

1. **Open the finding.** Go to the problem itself.
2. **The control.** Click it to open the rule.
3. **Unlink.** Remove this connection.
4. **Suggested by the VEYRS mapping.** Other rules that ask for the same thing.
5. **Link.** Connect the finding to a suggested rule.

## What it is for

One missing update can break a rule in five frameworks. This page shows all of them together. Connect the finding once to each rule. Then the auditor of each framework sees the same facts, and you do not write them five times.

A **finding** is one security problem on one device. A **control** is one rule of a framework.

## Connect the finding to more rules

1. Read the list **Suggested by the VEYRS mapping**.
2. Click **Link** next to a rule that fits.
3. The rule moves up to **Linked controls**.
4. Repeat only for the frameworks that you use.

## Remove a wrong connection

1. Find the rule in **Linked controls**.
2. Click **Unlink**. The finding and the rule stay. Only the connection goes away.

## What the columns mean

| Column | Meaning |
|---|---|
| **Framework** | The book of rules |
| **Control** | The number of the rule in that book |
| **Title** | What the rule asks for |
| **Why** | The reason that somebody wrote for the connection |

## If something does not look right

| You see | Do this |
|---|---|
| No suggestions | The rules that you linked have no similar rule, or all of them are linked |
| A suggestion does not fit | Do not link it. The suggestions are ideas of VEYRS, not of the publisher |
| No **Link** or **Unlink** button | Your role can only read. Ask a *Compliance Officer* |
