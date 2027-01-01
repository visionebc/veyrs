---
title: External attack surface
purpose: What a stranger on the Internet can see of your company: names, open doors and certificates.
version: current
status: Verified
---

# External attack surface

> **Where to find it:** Exposure management › External attack surface
>
> **Who can use it:** *Security Manager*, *Security Engineer*, *SOC Analyst* and *Executive / CISO* can read it. Changing needs a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *External attack surface* in [Settings › Modules](admin-modules.md).

![The computers that the Internet can see](img/easm.webp)

1. **Scopes and settings.** Says what VEYRS may look at.
2. **The numbers.** The yellow and red ones need your attention.
3. **Changes.** What is new since the last look.
4. **Apply.** Choose a filter or type a name, then click here.
5. **Classification.** If the computer is in your inventory.
6. **Open ports.** The open doors of this computer. A website uses 80 and 443.

## What it is for

Companies forget things on the Internet: an old campaign page, a test server. Attackers search for exactly these. This screen looks at your company from outside and compares the result with your [Inventory](assets.md).

VEYRS looks only at names and addresses that you allowed in [EASM scopes](easm-scopes.md). *EASM* is the short name of this screen.

## Deal with an unknown computer

1. In **Classification**, choose **Not in the register** and click **Apply**.
2. Click the name of the computer.
3. Ask your teams who it belongs to.
4. If it is yours, add it to the inventory. See [One host seen from the Internet](easm-host.md).
5. If nobody needs it, switch it off.

## Check what changed

![The list of changes](img/easm-changes.webp)

1. **Severity.** How important the change is.
2. **Change.** What happened: a new open door, a new computer, a certificate that ends soon.
3. **Acknowledge.** Tells the others that you saw it and took care of it.

A **certificate** proves that a website is real. When it ends, visitors see a warning.

## What the states mean

| State | Meaning |
|---|---|
| **Known asset** | It is in your inventory |
| **Not in the register** | Nobody told VEYRS about it. Find out who owns it |
| **Retired but answering** | Your inventory says that it is gone, but it still works. Switch it off |
| **Admin interfaces** | A page to control a system, open to everybody. Close it to the Internet |
| **Gone** | It does not answer any more |

The tab **Services** shows each open door. The tab **Certificates** shows when each certificate ends.

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Add a scope in [EASM scopes](easm-scopes.md) and allow it |
| **Last seen** is old | Open the scopes and click **Run now** |
| A computer of another company | Add it to **Exclusions** of the scope |
