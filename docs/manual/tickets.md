---
title: Tickets
purpose: The work orders of your team: who fixes what, until when, and how far it is.
version: current
status: Verified
---

# Tickets

> **Where to find it:** Work › Tickets
>
> **Who can use it:** everybody who can read tickets. Creating and moving them needs a role such as *Asset Owner*, *Security Engineer*, *Security Manager* or *Team Lead*.
>
> **If you do not see it:** your company uses another ticket system. Then the menu shows [Issues](issues.md).

![The board with the tickets](img/tickets.webp)

1. **Types.** Show all tickets, or only one type. Next to them you can search, or choose a priority, a team or a device.
2. **Board / List.** *Board* shows cards in columns. *List* shows a table.
3. **New ticket.** Write a work order by hand.
4. **A card.** One ticket. Click it to open the [ticket](tickets-item.md). A red date means that it is late.
5. **The three points.** Move the card without dragging it.

## What it is for

A **finding** says what is wrong. A **ticket** says who repairs it and how far the work is. VEYRS creates most tickets on its own. Look at the board every morning to see what your team has to do today.

> [!NOTE]
> A **group** is one ticket for the same problem on several devices. *Group 3/4* means that 3 of 4 devices are still open. Tick **Show sub-tickets** to see one card for each device.

## Move a ticket

1. Drag the card to another column. A column that is not allowed stays grey.
2. A window opens. Write a **Note**. For *Done* and *Cancelled*, also write the **Resolution**.
3. Click **Move**. The card stays in the new column.

> [!WARNING]
> When you move a group to *Done* or *Cancelled*, its open sub-tickets move with it. A closed or cancelled ticket cannot be opened again.

## Write a ticket by hand

![The window for a new ticket](img/tickets-new.webp)

1. **Title.** Say in a few words what has to be done.
2. **Type.** *Remediation* is a repair, *Incident* is something that is broken now.
3. **Priority.** How urgent it is.
4. **Description.** Everything that the person needs to know.
5. **Create.** The ticket appears in the column **Open**.

## Look for a ticket in the list

![The list of tickets](img/tickets-list.webp)

1. **Filters.** Choose the state, type, priority or team. **Sub-tickets** shows only groups or only single devices.
2. **Title.** What has to be done. Click the line to open the ticket.
3. **State.** How far the work is.
4. **Due.** The date it must be ready. **Overdue** means too late.

## What the columns mean

| Column | Meaning |
|---|---|
| **Open** | Nobody has started |
| **In progress** | Somebody is working on it |
| **On hold** | It waits for something. The time keeps running |
| **Verifying** | The repair is done, and somebody checks it |
| **Risk accepted** | The company decided to live with the problem. You cannot move cards in or out by hand |
| **Done** | Finished |
| **Cancelled** | It will not be done |

## If something does not look right

| You see | Do this |
|---|---|
| The board is almost empty | VEYRS remembers your last filters. Choose **All**, **Any priority** and **Any team**, and empty the device box |
| A finding has no ticket | Click **Create ticket** on the finding. A Security Manager can click **Sync with CVE** for all of them |
| A change cannot go to **Done** | A change needs an approval first. See [Ticket board](ticket-board.md) |
