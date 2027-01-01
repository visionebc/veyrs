---
title: Issues
purpose: The work orders that live in the ticket system of your company outside VEYRS, for example Jira or ServiceNow.
version: current
status: Verified
---

# Issues

> **Where to find it:** Work › Issues
>
> **Who can use it:** everybody who can read tickets. **Refresh** and **Unlink** need a role such as *Asset Owner*, *Security Engineer*, *Security Manager* or *Team Lead*.
>
> **If you do not see it:** VEYRS keeps the tickets itself, and the menu shows [Tickets](tickets.md). An administrator can change this in [Settings › Ticketing](admin-ticketing.md).

![The list of issues in the other system](img/issues.webp)

1. **Filters.** Search for a number, a CVE or a device. Choose the severity or the status.
2. **Issue.** The number in the other system. Click it to open it there.
3. **Remote status.** What the other system says.
4. **VEYRS finding.** What VEYRS says. Click it to open the [finding](findings-item.md).
5. **Refresh** and **Unlink.** Read the status again, or remove the connection.

## What it is for

Many companies already have one place for all work orders. An **issue** is such a work order outside VEYRS. Here you see which issue belongs to which security problem, without opening the other system. VEYRS still decides whether the problem is really repaired.

## Create an issue for a problem

1. Open the finding in [Findings](findings.md).
2. Click **Raise issue**. VEYRS creates it in the other system.
3. You come back to this list and see the new number.

For several findings, tick them in the list and click **Raise issues…**. A finding that already has an issue keeps it.

## Check the status now

1. Find the line.
2. Click **Refresh**. A message shows the new status.

> [!NOTE]
> **Unlink** only removes the connection. The issue in the other system stays open. After that, you can create a new issue for the finding.

## What the columns mean

| Column | Meaning |
|---|---|
| **What** | The task, the CVE, the severity and the risk |
| **Device** | Where the problem is |
| **Remote status** | The status in the other system. *never read* means that VEYRS has not asked yet |
| **VEYRS finding** | The state in VEYRS |
| **Dates** | Created, last day to finish, and last time VEYRS read the status |

## If something does not look right

| You see | Do this |
|---|---|
| The issue is done, but the finding is still open | Somebody closed the issue. Check the device, then change the state of the finding |
| The finding is closed, but the issue is open | Close the issue in the other system |
| A red text in the last column | VEYRS could not reach the other system. Show the text to your administrator |
| *The configured connector is missing or disabled* | An administrator has to repair the connection in [Settings › Ticketing](admin-ticketing.md) |
