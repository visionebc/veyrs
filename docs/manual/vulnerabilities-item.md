---
title: One vulnerability
purpose: One security hole with its description and all your devices that have it.
version: current
status: Verified
---

# One vulnerability

> **Where to find it:** Work › Vulnerabilities, then click a line
>
> **Who can use it:** everybody who can read vulnerabilities. **Re-score…** needs the role *Security Manager* or *Executive / CISO*. Only an administrator can use **Accept risk…**.

![The page of one vulnerability](img/vulnerabilities-item.webp)

1. **Accept risk…** Decide to live with the hole on all devices of the list.
2. **Re-score…** Calculate the risk again for all devices, because a protection is in place.
3. **Threat intel.** Opens what the world knows about this hole.
4. **The numbers.** The risk for you, the public score and the chance of an attack.
5. **Affected assets.** Your devices with this hole. Click a name to open its [finding](findings-item.md).
6. **Tickets.** The work orders for this hole.

## What it is for

Use this page to see how far the repair of one hole is, on all devices. It also helps when one decision is good for all of them, for example: *we wait for the new version in January*.

## See which devices are still open

1. Go to **Affected assets**.
2. Read **State**. *Remediated*, *Verified* and *Closed* are done. The others are still open.
3. Click the device to see how to repair it.

## Accept the risk on all devices

Click **Accept risk…**. This window opens.

![The window to accept the risk](img/vulnerabilities-item-accept.webp)

1. **Compensating controls.** Tick the protections that exist on the devices. The risk is calculated again with them.
2. **Reason.** Explain why you do not repair it now.
3. **Review date.** On that day the findings and their tickets come back.
4. **Accept risk.** Every open finding of this hole changes to **Accepted Risk**.

> [!WARNING]
> This counts for every device at once, and nothing is repaired. Without a **Review date** the decision has no end. To take it back, open each finding and click **More**, then **Withdraw the acceptance…**.

## What the columns mean

| Column | Meaning |
|---|---|
| **Risk** | How dangerous the hole is on this device |
| **CVSS here** | The score after a new calculation. A line means that nobody has calculated it |
| **Controls** | The protections named when the risk was accepted |
| **Review date** | When an accepted risk comes back |
| **Team** | Who repairs it |
| **SLA due** | The last day to finish |

## If something does not look right

| You see | Do this |
|---|---|
| **Accept risk…** is missing | You are not an administrator, or no finding is open |
| *No finding on your assets* | None of your devices has this hole |
| A device is missing | Check its programs in the [Inventory](assets.md) |
