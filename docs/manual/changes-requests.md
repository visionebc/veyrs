---
title: Change requests
purpose: Planned work on your systems, from the idea to the approval, the date and the check.
version: current
status: Verified
---

# Change requests

> **Where to find it:** Work › Change requests
>
> **Who can use it:** *Security Engineer* and *Security Manager* can write changes. An *Auditor* can read them. Only the approvers can approve. Only an administrator can cancel.
>
> **If you do not see it:** an administrator turns on *Change management* in [Settings › Modules](admin-modules.md).

![The list of change requests](img/changes-requests.webp)

1. **New change.** Write a new request.
2. **The four numbers.** What waits for a decision, what has a date, what is being checked and what failed.
3. **Filters.** Choose a state or a type.
4. **Risk.** How dangerous the change is. VEYRS calculates it.
5. **State.** How far it is.
6. **Window.** When it happens. *outside window* means not in the agreed time.

## What it is for

A **change** is planned work on a system, for example an update of a firewall. Such work can stop the shop. So a second person says yes first, and the work gets a good time and a way back. The **CAB** is the group of people who approve changes.

## Ask for a change

![The window for a new change](img/changes-requests-form.webp)

1. **Title.** Say what you want to do.
2. **Type.** *Normal* is right for most changes. See the table.
3. **Implementation plan.** The steps, one after the other.
4. **Backout plan.** How to go back if it fails. Normal and emergency changes need it.
5. **Findings.** The numbers of the findings that this change repairs. Copy **Finding ID** from the page of the [finding](findings-item.md). The device comes with it.
6. **Save.** The change is a draft. Nobody has to decide yet.

Then open the change and click **Submit to CAB**. The approvers get a message.

## Approve or reject a change

![The page of one change](img/changes-requests-detail.webp)

1. **Approve.** Say yes. You can add a comment.
2. **Reject.** Say no and write why. One *no* is enough.
3. **Plan.** Read what will happen and how to go back.
4. **Risk and impact.** Why the change has this risk, and which services it touches.
5. **CAB approvals.** Who has to decide, and who has decided.
6. **History.** Every step with date and person.

You cannot approve your own change. A change with critical risk needs two approvals.

## Do the work

1. Click **Schedule change** and choose the start and the end. The window shows the next possible time.
2. When the time comes, click **Start implementation**.
3. Do the work. Then click **Mark implemented**. If you went back, click **Backed out**.
4. Click **Request verification**.
5. Another person checks the result and clicks **Verification passed** or **Verification failed**.
6. Click **Close**.

After **Verification passed** the findings of the change are **Verified**.

## What the types mean

| Type | Meaning |
|---|---|
| **Standard** | Small work that you do often. It is approved in advance |
| **Normal** | Needs an approval and a time inside a change window |
| **Emergency** | Cannot wait. Needs a reason, and a review note before you close it |

## If something does not look right

| You see | Do this |
|---|---|
| The date is refused | The time is not inside a window for these devices. Look at the [Change calendar](changes-calendar.md) |
| A critical change stays in **Waiting for CAB** after one approval | It needs a second approver. Ask an administrator to check the [policy](changes-config.md) |
| You cannot confirm the check | The person who did the work cannot do it. Ask a colleague |
