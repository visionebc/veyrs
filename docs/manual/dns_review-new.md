---
title: New domains
purpose: The Internet names that nobody in your company had asked for before.
version: current
status: Verified
---

# New domains

> **Where to find it:** Security operations › DNS review › New domains
>
> **Who can use it:** *DNS Reviewer* and *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *DNS and connections review* in [Settings › Modules](admin-modules.md), and gives you the role *DNS Reviewer* in [Administration › Users](admin-users.md).

![Names that are new for the company](img/dns_review-new.webp)

1. **Period.** How many days back.
2. **Domain.** Write a part of a name to find it. Click **Apply**.
3. **First asked on.** The day when somebody asked for it for the first time.
4. **First device.** The device that asked. Click it to see its findings.

## What it is for

A **domain** is a name on the Internet, for example `example.com`. Each day your company asks for some new names. Most of them are harmless. But a false bank page or a bad program also begins with a new name. Use this list when you search the beginning of a problem.

## Search the beginning of a problem

1. Open **Security operations › DNS review › New domains**.
2. Choose the **Period**, for example **7 days**.
3. Look for names that you do not know, on the day when the problem began.
4. Click the device to see what else it did.

## If something does not look right

| You see | Do this |
|---|---|
| **VEYRS is still learning** | Wait. It needs one week of records to know what is usual |
| Very many new names on the first days | This is normal. Everything is new at the beginning |
