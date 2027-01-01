---
title: Change management
purpose: Here you decide when work on systems is allowed, and who approves it.
version: current
status: Verified
---

# Change management

> **Where to find it:** Settings › Policies & automation › Change management
>
> **Who can use it:** *Security Engineer*, *Security Manager* and *Auditor* can look. Only an administrator can change it.
>
> **If you do not see it:** an administrator turns on *Change management* in [Settings › Modules](admin-modules.md).

![The settings for changes](img/changes-config.webp)

1. **Add window.** Write a new time for work.
2. **When.** The day, the start, the length in minutes and the time zone.
3. **Next start.** When the window opens the next time.
4. **Approval policies.** The rules for each type of change.
5. **Needed.** How many people must say yes.
6. **Edit.** Change the rule of this type.

## What it is for

A **change** is planned work on a system, for example an update. You set two things here: *when* people may do it and *who* must agree. You do this once at the start, and again when your teams change. The rules count for all [Change requests](changes-requests.md).

## Add a change window

![The window to add a change window](img/changes-config-window.webp)

1. **Name.** A name that everybody understands.
2. **Time zone.** The place of the clock, for example *Europe/Zurich*.
3. **Days.** Tick one or more days of the week.
4. **Start (HH:MM).** The time it begins, for example 22:00.
5. **Duration (minutes).** How long it is. 240 is four hours.
6. **Host names.** The devices it counts for, with a comma between them. Empty means all devices.

Click **Add**. The window appears in the list and in the [Change calendar](changes-calendar.md) every week.

> [!WARNING]
> **Delete** removes a window at once. There is no question before it, and you cannot undo it. Look twice at the line.

## Change who approves

1. Click **Edit** on the line of the type, for example *Normal*.
2. Write the roles in **Approver roles**, with a comma between them, for example `security-manager, security-engineer`.
3. Write the number in **Approvals needed**.
4. Click **Save**. The new approvers decide on the changes that somebody submits from now on.

> [!TIP]
> A change with critical risk always needs two approvals. Name at least two roles, so that two people can decide.

## What the rules mean

| Rule | Meaning |
|---|---|
| **Approvers** | The roles that may say yes |
| **Pre-approved** | Nobody has to decide. Only for standard changes |
| **Window required** | The work must be inside a change window |
| **Approved scripts required** | A script in the change must be [approved](remediation_plus-scripts.md) first |

## If something does not look right

| You see | Do this |
|---|---|
| Nobody can give a change a date | There is no window for these devices. Add one |
| The time in the calendar is wrong | Check **Time zone**. A new window starts with *UTC*, the world time |
| **Add window** is missing | You are not an administrator |
