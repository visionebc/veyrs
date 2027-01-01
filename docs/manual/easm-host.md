---
title: One host seen from the Internet
purpose: What VEYRS saw on one computer from outside, and the buttons to put it into your inventory.
version: current
status: Verified
---

# One host seen from the Internet

> **Where to find it:** Exposure management › External attack surface, then click a host
>
> **Who can use it:** everybody who can read the external attack surface. The two buttons need a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *External attack surface* in [Settings › Modules](admin-modules.md).

![One computer that is not in the inventory](img/easm-host.webp)

1. **Promote to asset.** Puts this computer into your inventory as a new asset.
2. **Link to an asset.** Joins it with an asset that you already have.
3. **Discovery.** The addresses, and when VEYRS saw it first and last.
4. **Exposure.** Open doors, programs and dangerous services.
5. **Services.** Each open door with the program behind it.
6. **Certificates.** Who made the certificate and how many days are left.

## What it is for

Use this page to decide about one computer: is it ours, is it needed, and is it safe? In the example, everybody on the Internet can open a page for administrators and a database. That is an emergency.

## Put the computer into your inventory

1. Click **Promote to asset**.
2. Check the **Asset name** and choose the **Criticality**.
3. Confirm. The new asset gets the exposure *Internet*.
4. Open it in the [Inventory](assets.md) and give it a team.

If the computer is already in the inventory under another name:

1. Open that asset in the inventory. The long code at the end of the web address is its id.
2. Come back here and click **Link to an asset**.
3. Paste the code in **Asset id** and confirm.

## What the marks mean

| Mark | Meaning |
|---|---|
| **Admin interface** | A page to control the system. It must not be open to everybody |
| **Exposed services** | A database or a remote access that strangers can reach |
| **Self-signed** | The computer made its own certificate. Visitors see a warning |
| **Untrusted chain** | Nobody known confirms the certificate |
| **Reachable from the internet** | *Yes* means that VEYRS got an answer from outside |

**Exposure history** and **Changes** at the end of the page show what was open on which day.

## If something does not look right

| You see | Do this |
|---|---|
| A door that must not be open | Ask the network team to close it. Then look again after the next run |
| The computer is not yours | Add its name to **Exclusions** in [EASM scopes](easm-scopes.md) |
| Old information | Click **Run now** in the scopes |
