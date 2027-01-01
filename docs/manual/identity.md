---
title: Identity exposure
purpose: The accounts that would help an attacker most, and the weak points in your list of users.
version: current
status: Verified
---

# Identity exposure

> **Where to find it:** Exposure management › Identity exposure › Overview
>
> **Who can use it:** *SOC Analyst*, *Security Engineer* and *Security Manager* can read it. Changing needs a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Identity exposure* in [Settings › Modules](admin-modules.md).

![The overview of accounts and weak points](img/identity.webp)

1. **The numbers.** All users, and how many have special rights.
2. **Open detections.** How many weak points are open, by severity.
3. **By kind.** The same, by type of weak point. Click one to see its list.
4. **Highest exposure.** The accounts with the highest danger. Click a name to open it.

## What it is for

Your company has a **directory**: the central list of users, groups and computers. An attacker who gets one strong account can control everything. This screen finds accounts with too many rights, old accounts and weak password rules.

VEYRS only reads the directory. It never changes an account and never reads passwords.

## Reduce the danger

1. Look at **Highest exposure**. Start with the first name.
2. Click it. [The page of the account](identity-principals-item.md) shows why its number is high.
3. Ask the person who manages the accounts to repair it in the directory.
4. After the next collection, the weak point goes away by itself.

## What the words mean

| Word | Meaning |
|---|---|
| **Principal** | Everything with an account: a person, a group, a computer or a program |
| **Privileged** | It has more rights than a normal user |
| **Tier 0** | It can control everything. There should be very few |
| **Service account** | An account for a program, not for a person |
| **Exposure** | The danger of the account, from 0 to 100 |
| **Detection** | A weak point that VEYRS found |

The other pages of this section are [Principals](identity-principals.md), [Privileged accounts](identity-privileged.md) and [Identity detections](identity-detections.md).

## If something does not look right

| You see | Do this |
|---|---|
| Everything is 0 | No directory is connected. See [Identity directories](identity-config.md) |
| The collection of a directory is **Failed** | Open the directories and click **Test** to see the reason |
| Many **Tier-0 principals** | Open [Privileged accounts](identity-privileged.md) and check each one |
