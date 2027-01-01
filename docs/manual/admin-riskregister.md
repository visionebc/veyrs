---
title: Risk register
purpose: One switch: does your organization keep its list of business risks in VEYRS or not?
version: current
status: Verified
---

# Risk register

> **Where to find it:** Settings › Policies & automation › Risk register
>
> **Who can use it:** only an administrator can change it.

![The switch for the risk register](img/admin-riskregister.webp)

1. **The state of today.** Here the register is on.
2. **Last changed and Reason.** Who changed it, and why. Empty if nobody ever did.
3. **Turn the risk register off.** The switch.
4. **With the register off.** What stops and what still works.

## What it is for

The **risk register** is a list of things that can go wrong and are not a hole in one device. Examples are a supplier that may close, or only one person who knows a system. You work with this list in [Risks](risks.md). Some companies keep it in another program. Then turn it off here, so that nobody keeps two lists.

## Turn the register off

1. Open **Settings › Policies & automation › Risk register**.
2. Click **Turn the risk register off**.
3. Write the **Reason**, for example "We keep our risks in another program".
4. Click **Turn off**.

Nobody can add, change or remove a risk any more. The risks you wrote are not deleted and can still be read.

## Turn it on again

1. Click **Turn the risk register back on**.
2. Write a **Reason** if you like and click **Turn on**.

All the risks are there as before.

## What stops and what still works

| When the register is off | |
|---|---|
| Add a risk | Stops |
| Change a risk or the people responsible for it | Stops |
| Remove a risk | Stops |
| Read the risks that are already there | Works |
| Findings, tickets and the risk number of a finding | Work as always |

> [!NOTE]
> The risk number of a [finding](findings.md) is something different. This switch does not change it.

## If something does not look right

| You see | Do this |
|---|---|
| You cannot add a risk | Look here: the register may be off |
| You cannot click the switch | You are not an administrator. Ask one |
