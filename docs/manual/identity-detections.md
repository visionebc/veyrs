---
title: Identity detections
purpose: The weak points in your list of users, the most dangerous first.
version: current
status: Verified
---

# Identity detections

> **Where to find it:** Exposure management › Identity exposure › Detections
>
> **Who can use it:** *SOC Analyst*, *Security Engineer* and *Security Manager* can read it. **Resolve** and **Accept** need a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Identity exposure* in [Settings › Modules](admin-modules.md).

![The list of weak points](img/identity-detections.webp)

1. **Apply.** Choose **Status**, **Severity** or **Kind**, then click here.
2. **Detection.** What is wrong. The small text says why it is dangerous.
3. **Principal.** The account with the weak point. Click it to see everything.
4. **Last seen.** The last time VEYRS found it.
5. **Resolve.** Say that it is repaired. **Accept** says that you live with it.

## What it is for

This is the work list for the person who manages the accounts. Each line is one weak point in one account. You repair it in the directory, not here.

## Repair a weak point

1. Take the first line. Read the small text.
2. Make the change in the directory, for example a new long password.
3. Click **Resolve**.
4. At the next collection VEYRS checks it. If the weak point is still there, the line opens again.

If your company decides to live with it:

1. Click **Accept**.
2. Write the reason. It stays in the history.

## What the weak points mean

| Text | In simple words |
|---|---|
| **trusted for unconstrained delegation** | This computer can act as any person who connects to it |
| **is kerberoastable** | Every user can take a locked copy of the password and try to open it |
| **is AS-REP roastable** | The same, and even without an account |
| **password that never expires** | A stolen password works for ever |
| **enabled but inactive** | Nobody uses the account, but it still works |

## What the states mean

| Status | Meaning |
|---|---|
| **Open** | Somebody must repair it |
| **Accepted** | Your company lives with it, with a reason |
| **Resolved** | A person said that it is repaired |
| **No longer seen** | The last collection did not find it any more |

## If something does not look right

| You see | Do this |
|---|---|
| A repaired line is **Open** again | The change did not work. Check the account in the directory |
| You accepted the wrong line | Choose **Accepted** in **Status**, click **Apply** and then **Reopen** |
| The list is empty | Check the filter first, then the [directories](identity-config.md) |
