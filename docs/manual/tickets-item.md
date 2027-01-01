---
title: One ticket
purpose: One work order with all its details, the comments of the team and its history.
version: current
status: Verified
---

# One ticket

> **Where to find it:** Work › Tickets, then click a card or a line
>
> **Who can use it:** everybody who can read tickets. Changing them needs a role such as *Asset Owner*, *Security Engineer*, *Security Manager* or *Team Lead*.

![The page of one ticket](img/tickets-item.webp)

1. **Transition…** Moves the ticket to the next step.
2. **Detail.** What is wrong, until when it must be ready, and the links to the problem and the finding. **Next states** shows which steps are possible now.
3. **Device.** The device you have to repair, with its address and its team.
4. **Comments.** What the team wrote. The **+** adds a comment.
5. **History.** Every change, with date and person.

## What it is for

This page holds everything one person needs to do the work. Questions and answers stay here, not in e-mails. Later, everybody can see who did what.

## Write a comment

Click the **+** next to **Comments**. This window opens.

![The window to write a comment](img/tickets-item-comment.webp)

1. **The buttons.** Make text bold, add a list or a link. The **@** names a person, who then gets a message.
2. **The text.** Write what you did or what you need.
3. **Add comment.** The comment appears at once.

To answer somebody, click **Reply** under the comment.

## Finish the ticket

1. Click **Transition…**.
2. Choose **Resolved** in **Target state**.
3. Write a **Note** and the **Resolution**: what did you do?
4. Click **Transition**. The finding of this ticket changes to **Remediated**.

> [!WARNING]
> **Closed** and **Cancelled** are final. A **Resolved** ticket can go back to **In Progress**, but a closed one cannot.

## What the details mean

| Detail | Meaning |
|---|---|
| **CVE** | The public number of the security hole |
| **Finding** | The [finding](findings-item.md) that this ticket repairs |
| **Group** | The ticket that collects all devices with the same problem |
| **Sub-tickets** | Only on a group: one line for each device |
| **Due** | The last day to finish |
| **Resolution** | How it was solved |
| **Push to ITSM…** | Sends the ticket to another ticket system of your company |

## If something does not look right

| You see | Do this |
|---|---|
| **Transition…** is grey | The ticket is closed or cancelled. Write a new ticket if there is still work |
| You want to choose *Risk accepted* | Accept the risk on the [finding](findings-item.md). The ticket follows on its own |
| A sub-ticket closed on its own | A scan or a new version showed that the device is repaired. Read **History** |
