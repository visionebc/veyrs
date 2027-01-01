---
title: Ticketing
purpose: One choice for the whole organization: do the work orders live in VEYRS, or in the ticket system your company already has?
version: current
status: Verified
---

# Ticketing

> **Where to find it:** Settings › Data intake › Ticketing
>
> **Who can use it:** only an administrator can change it.

![The page that says where tickets live](img/admin-ticketing.webp)

1. **The choice of today.** Here the tickets live in VEYRS.
2. **The mode.** *internal* means VEYRS. *external* means the other system.
3. **Last changed and Reason.** Who changed it, and why. Empty if nobody ever did.
4. **Hand ticketing to an external ITSM.** Changes to the other system.
5. **In external mode.** What stops and what still works after the change.

## What it is for

A **ticket** is a work order: "please install this update". An **ITSM** is the system where a company keeps all its work orders, for example Jira or ServiceNow. If your technicians already work in such a system, they should not need a second list. This page moves the new work there.

> [!NOTE]
> You decide this once, when you start. Most organizations never change it again.

## Move the tickets to your own system

1. Connect the system first: [Data sources](integrations.md), tab **ITSM connectors**. Use **Test** there.
2. Open **Settings › Data intake › Ticketing**.
3. Click **Hand ticketing to an external ITSM**.
4. Choose the system in **Which system owns the work** and write a **Reason**.
5. Click **Hand it over**.

From now on, new work goes to that system. VEYRS still keeps the findings, the risk and the deadlines.

> [!WARNING]
> The **Tickets** section disappears from the menu for everybody in your organization. The tickets that are open now are not copied to the other system. They stay in VEYRS and can be finished there.

## Go back to VEYRS

1. Click **Move back to the VEYRS queue**.
2. Write a **Reason** and click **Use the VEYRS queue**.

The menu shows **Tickets** again. What was sent to the other system stays there. VEYRS does not close it.

## What the two modes mean

| | internal | external |
|---|---|---|
| New work | A ticket in VEYRS | A ticket in your system |
| **Tickets** in the menu | Yes | No |
| Old VEYRS tickets | Normal | They stay and can be finished |
| Automatic tickets | Open in VEYRS | Open in your system |

## If something does not look right

| You see | Do this |
|---|---|
| A message says to create a connector first | Add one in [Data sources](integrations.md), tab **ITSM connectors** |
| **Tickets** is gone from the menu | The mode is *external*. Look for the work in your own system, or in [Issues](issues.md) |
| A ticket is closed in the other system, but the finding is still open | This is correct. VEYRS closes a finding when it sees that the problem is really gone |
