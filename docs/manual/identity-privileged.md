---
title: Privileged accounts
purpose: Everybody with special rights. This list should be short, and you should know every name.
version: current
status: Verified
---

# Privileged accounts

> **Where to find it:** Exposure management › Identity exposure › Privileged accounts
>
> **Who can use it:** *SOC Analyst*, *Security Engineer* and *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Identity exposure* in [Settings › Modules](admin-modules.md).

![The list of accounts with special rights](img/identity-privileged.webp)

1. **The name.** Click it to see all details. The small text says which group gives the rights.
2. **Privilege.** *Tier 0* can control the whole company. *Privileged* has some special rights.
3. **Exposure.** The danger of the account, from 0 to 100.
4. **Last sign-in.** When the account was used last.
5. **Status.** If the account can sign in.

## What it is for

An account with special rights is like a master key. You want few keys, and you want to know who has them. Read this list with the head of your team every three months.

The list also shows hidden rights. One example: *member of Domain Admins (via Server Team)*. The person is in a normal group, and that group is inside a strong one. It also contains people who can switch strong rights on when they need them.

## Check the list

1. Read each name. Ask: does this person need these rights **today**?
2. Look at **Last sign-in**. Nobody uses a key for months? Take it back.
3. Look at **Status**. A **Disabled** account must leave the strong group too.
4. Look for **Service**. A program needs special rights only in rare cases.
5. Ask the administrator of the directory to make the changes there.

The new state appears here after the next collection.

## If something does not look right

| You see | Do this |
|---|---|
| A name that nobody knows | Tell your security team today |
| Rights **via** another group | Open the account. **Member of (all levels)** shows the way |
| The list is empty | No directory was read yet. See [Identity directories](identity-config.md) |
