---
title: Diagnostics
purpose: A health check of VEYRS itself: what does not work on its servers, and what to do about it.
version: current
status: Verified
---

# Diagnostics

> **Where to find it:** Settings › Platform › Diagnostics
>
> **Who can use it:** only an administrator of the whole installation.

![The health check with its results](img/admin-diagnostics.webp)

1. **The four numbers.** How many checks fail, warn, inform or are good.
2. **Check again.** Does all the checks now.
3. **Status.** How serious it is. Start with *Failing*.
4. **Finding.** What is wrong, in one sentence, with the detail below.
5. **What to do.** The advice. Often it is a command for the server.

## What it is for

VEYRS runs on one or more servers. A server that belongs to VEYRS is called a **node**. This page compares what should run on each node with what really runs. Open it when VEYRS is slow, when e-mails do not arrive, or after an update.

> [!NOTE]
> This page only looks. It changes nothing on the servers, so you can use it without fear.

## Repair what is failing

1. Open **Settings › Platform › Diagnostics**.
2. Look at **Failing**. If it is 0, there is nothing urgent.
3. Read the first red line and its **What to do**.
4. If it is a command, send the line to the person who runs the server. The column **Node** says which server.
5. After the repair, click **Check again**. The line disappears when all is well.

Do the same with the yellow lines when you have time.

## Remove an old server from the list

Below the table there is one box for each node, with the programs that should run there.

1. Find the box of the server that does not exist any more.
2. Click **Forget node**. The button appears only on a node that no longer reports.

If the server still exists, it comes back to the list when it reports again.

## What the states mean

| State | Meaning |
|---|---|
| **Failing** | Something does not work now. Repair it today |
| **Warning** | It still works, but it can become a problem, for example a disk that is almost full |
| **Note** | Only information. You do not have to do anything |
| **Passed** | The check is good |

## If something does not look right

| You see | Do this |
|---|---|
| **Notifications waiting** | Messages are not sent. The hourly work of VEYRS may be stopped. Follow **What to do** |
| A disk is almost full | Ask for more space, or have old files deleted, before it is full |
| An agent has not checked in | See [Scanning agents](admin-agents.md) |
| A job is failing | Read the reason in [Module jobs](admin-jobs.md) |
