---
title: Principals
purpose: All users, groups, computers and program accounts of your directories in one list.
version: current
status: Verified
---

# Principals

> **Where to find it:** Exposure management › Identity exposure › Principals
>
> **Who can use it:** *SOC Analyst*, *Security Engineer* and *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Identity exposure* in [Settings › Modules](admin-modules.md).

![The list of accounts](img/identity-principals.webp)

1. **Search.** Type a part of the name.
2. **Apply.** Click here after you type or choose a filter.
3. **Privilege.** *Tier 0* can control everything. *Privileged* has special rights. Empty is normal.
4. **Exposure.** The danger from 0 to 100. The highest are at the top.
5. **The name.** Click it to open [the account](identity-principals-item.md). The small text says which group gives the rights.

## What it is for

A **principal** is everything that can sign in or have rights: a person, a group, a computer, a program. Use this list to find one account. It also answers questions such as "which programs have special rights?".

## Find program accounts with special rights

1. In **Service accounts**, choose the program accounts.
2. In **Privilege**, choose the privileged ones.
3. Click **Apply**.
4. Open each one and ask: does this program really need these rights?

## What the columns mean

| Column | Meaning |
|---|---|
| **Kind** | User, group or computer. **Service** marks an account for a program |
| **Last sign-in** | When it was used last. A date long ago means that nobody needs it |
| **Status** | *Enabled* works. *Disabled* cannot sign in |

## If something does not look right

| You see | Do this |
|---|---|
| A person who left the company is **Enabled** | Ask the administrator of the directory to disable the account |
| A new person is missing | Click **Collect now** in [Identity directories](identity-config.md) |
| The list does not change | Click **Apply** after you choose a filter |
