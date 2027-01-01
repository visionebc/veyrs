---
title: Automation
purpose: What VEYRS does without being asked: open tickets for serious problems and start small chains of steps, called workflows.
version: current
status: Verified
---

# Automation

> **Where to find it:** Settings › Policies & automation › Automation
>
> **Who can use it:** *Security Manager* and the administrator can change it. The *Auditor* can read it.

![The conditions for automatic tickets](img/automation.webp)

1. **Open tickets automatically.** The main switch.
2. **Minimum VEYRS risk score.** Only problems with this risk or more. The scale goes from 0 to 100.
3. **Only these severities.** With no box ticked, all severities count.
4. **Preview these settings.** Shows how many tickets would be opened. Nothing is saved.
5. **Save.** From now on VEYRS uses these conditions.
6. **The existing backlog.** Open tickets now for problems that are already in the list.

## What it is for

Without automation, a person opens each ticket. With it, VEYRS opens a [ticket](tickets.md) for every problem that meets **all** your conditions. It never opens two tickets for the same finding. When the problem is fixed, the ticket closes by itself.

## Turn on automatic tickets

1. Open the tab **Automatic tickets**.
2. Tick **Open tickets automatically**.
3. Tick **Critical** and **High**. Start with little; you can add more later.
4. Click **Preview these settings** and read the number.
5. If the number is good for your teams, click **Save**.

VEYRS looks for new tickets to open every hour.

> [!WARNING]
> **Open them for real…** opens a ticket for every old finding that fits. There can be hundreds, and there is no button to undo it. Click **Dry run the backfill** first: it only counts.

## Make a workflow

A **workflow** is a short list of steps that starts when something happens.

1. Open the tab **Workflows** and click **New workflow**.

![The form of a workflow](img/automation-workflow.webp)

1. **Name.** Say what it does.
2. **Run this when…** What starts it, for example "a deadline has passed".
3. **A step.** Choose what VEYRS does. The steps run from top to bottom.
4. **Recipients.** Who gets the message: the person who has the finding, a team or an e-mail address.

To finish it:

1. Click **Add a step** below the last step if you need more.
2. Click **Save**. The workflow works for things that happen from now on, not for the past.

> [!TIP]
> **Seed the built-in set** adds ready-made workflows. Change them instead of starting from zero.

## What the steps mean

| Step | What it does |
|---|---|
| **Open a ticket** | Opens a ticket for the finding, or uses the open one |
| **Notify somebody** | Sends a message in VEYRS, by e-mail or by another channel |
| **Move the finding** | Changes the state of the finding |
| **Tag the asset** | Puts a label on the device |
| **Set ticket priority** | Needs the step *Open a ticket* before it |
| **Comment on the ticket** | Needs the step *Open a ticket* before it |

## If something does not look right

| You see | Do this |
|---|---|
| No tickets are opened | Check the switch, then click **Preview these settings**. If the number is 0, your conditions are too strict |
| Findings without a team get no ticket | Take the tick away from **Only findings that already have an owner**, or give the devices a team |
| Nobody got the message of a workflow | Open the tab **Workflow runs** and read **Error** in that line |
| Tickets do not appear in VEYRS | Your company may use another ticket system. See [Ticketing](admin-ticketing.md) |
