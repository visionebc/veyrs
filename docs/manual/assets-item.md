---
title: One asset
purpose: Everything about one device: what it is, who looks after it, what is installed and what is wrong with it.
version: current
status: Verified
---

# One asset

> **Where to find it:** Estate › Inventory, then click an asset
>
> **Who can use it:** everybody who can read assets. Changing needs a role such as *Security Engineer*, *Security Manager* or *Asset Owner*. Only an *Organization Administrator* can delete.

![The page of one server](img/assets-item.webp)

1. **Edit.** Change the owner, the team, the importance and the protections.
2. **Re-correlate.** Check the installed products again against all known security holes.
3. **Delete.** Remove the asset.
4. **Max VEYRS risk.** The highest risk of all its problems, from 0 to 100.
5. **Business context.** Why this device matters and who looks after it.
6. **Installed products.** The programs on the device, with their versions.

## What it is for

Open this page when you want to know the state of one device. You see its problems and what to install. It also helps you check that the information about the device is right.

> [!TIP]
> VEYRS compares the **Installed products** with public lists of security holes. No product and no version means no result, even when the device has holes.

## Say how important the device is

1. Click **Edit**.
2. Choose the **Owner** and the **Team**. The team gets the work.
3. Choose **Criticality**, **Data classification** and **Exposure**. The small "i" explains each value.
4. Under **Compensating controls**, tick only protections that really exist. Each one lowers the risk by the share shown.
5. Click **Save**.

A **compensating control** is a protection in front of the device, for example a firewall that blocks attacks.

## Find out what to install

![The fix plan of one server](img/assets-item-fix.webp)

1. **Fix plan.** One block for each program. It says which version repairs the problems.

| Line | Meaning |
|---|---|
| **Best single target** | The one version that repairs the most problems |
| **Upgrade path** | The steps from your version to the new one |
| **Which version fixes what** | Each version and the holes it closes |
| **No known fix** | No repaired version is known. Protect the device in another way |

After the update, a new scan or a new sync brings the new version. Then click **Re-correlate**.

## Remove a device

> [!WARNING]
> **Delete** takes the asset out of the inventory. Its findings close and their tickets go to *Done*. Do this only when the device does not exist any more.

## If something does not look right

| You see | Do this |
|---|---|
| **Installed products** is empty | The device needs a scan or an asset source. Ask who runs the [Scanner](scanner.md) |
| The risk looks too low | Check **Exposure** and **Criticality**. Remove protections that do not exist |
| The device has no owner | Click **Edit** and choose the **Owner** and the **Team** |
| A problem you repaired is still there | Check the version in **Installed products**. Then click **Re-correlate** |
