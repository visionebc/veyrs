---
title: Playbooks
purpose: The list of automatic plans. A playbook does the first steps of a job in the same way each time.
version: current
status: Verified
---

# Playbooks

> **Where to find it:** Security operations › Playbooks
>
> **Who can use it:** *Security Manager*, *SOC Analyst* and *Auditor* can read. *Detection Engineer* can write them. Only an *Organization Administrator* can add the starter playbooks.
>
> **If you do not see it:** an administrator turns on *Security orchestration (SOAR)* in [Settings › Modules](admin-modules.md).

![The list of playbooks](img/soar.webp)

1. **Add starter playbooks.** Get ready examples. They are switched off when they arrive.
2. **New playbook.** Start your own.
3. **A playbook.** Click it to open [the drawing with its steps](soar-editor.md).
4. **State.** Shows if it is switched on or off.
5. **Version.** The number that runs now. **Draft changed** means that there are changes which do not run yet.
6. **Triggers.** What starts it, for example a new alert or a time.

## What it is for

When an alert comes, people always do the same first steps: look up the address, find the owner, open a ticket. A **playbook** does these steps for you, in seconds, also at night. For a dangerous step it stops and asks a person.

> [!TIP]
> Begin with the starter playbooks. Open one and read it like a drawing, from the start to the end.

## Look at a ready playbook

1. Click **Add starter playbooks**. New lines appear in the list.
2. Click a name.
3. Click a box to see what this step does.
4. Change what you want, and click **Save draft**.

## Make your own

1. Click **New playbook**.
2. Write a **Name** and a **Description**.
3. Click **Create**. The empty drawing opens. The new playbook is switched off.
4. Follow [Playbook editor](soar-editor.md).

## What the numbers at the top mean

| You see | Meaning |
|---|---|
| **Playbooks** | How many there are, and how many are switched on |
| **Active runs** | How many work now |
| **Waiting for approval** | How many wait for a person. Open [Approvals](soar-approvals.md) |
| **Failed runs** | How many stopped with an error. Open [Runs](soar-runs.md) |

## What Version means

| You see | Meaning |
|---|---|
| **v2** | Version 2 is published. This one runs |
| **Draft changed** | Somebody changed it, but has not published it |
| **Not published** | It can not run yet |

## If something does not look right

| You see | Do this |
|---|---|
| A playbook does nothing | Look at **State** and **Version**. It must be switched on and published |
| Nothing runs at all | Perhaps an administrator stopped all playbooks. Check [SOAR settings](soar-config.md) |
| There is no **New playbook** button | You may only read. Ask a *Detection Engineer* |
