---
title: Jobs
purpose: The list of everything VEYRS does in the background, such as reading a device list or importing a report. You see what is running, what failed and why.
version: current
status: Verified
---

# Jobs

> **Where to find it:** the **Jobs** icon at the foot of the menu, next to Settings
>
> **Who can use it:** everybody. You see your own jobs. An administrator can also see the jobs of everybody.

![The list of background jobs, one of them still running](img/jobs.webp)

1. **Whose jobs.** *My jobs*, or *Everybody in this organization* if you are an administrator.
2. **State.** Show only one state, for example only the jobs that failed.
3. **Job.** What VEYRS was asked to do. The small line below is a technical name; you can ignore it.
4. **State.** How the job is going. A running job also shows how far it is.
5. **Result.** The answer of the job. If it failed, you read the reason here in red.
6. **Stop.** Ends a job that is still running.

## What it is for

Some work takes minutes, for example reading a list of thousands of devices. VEYRS does this work in the background, so you can go on using the other screens. Open **Jobs** to see if the work is ready, or why it did not work.

## Follow a job

1. Click the **Jobs** icon at the foot of the menu.
2. Find your job. The newest is at the top.
3. Wait. The list refreshes by itself while something is running.
4. When the state is **Succeeded**, open the screen where the result belongs, for example [Inventory](assets.md).

## Stop a job

1. Find the job with the state **Running** or **Queued**.
2. Click **Stop**.
3. The job ends at the next safe moment. This can take some seconds. The state changes to **Stopped**.

> [!WARNING]
> A stopped job saves nothing of what it did. To get the result, you must start the work again from the beginning.

## What the states mean

| State | Meaning |
|---|---|
| **Queued** | The job waits for its turn |
| **Running** | VEYRS is working on it now |
| **Succeeded** | It is ready |
| **Failed** | It did not work. The reason is in **Result** |
| **Stopped** | Somebody stopped it |
| **Interrupted** | VEYRS was restarted in the middle of the job. Start the work again |

## If something does not look right

| You see | Do this |
|---|---|
| Your job is not in the list | Set the second filter to **Any state** |
| *Failed*, and the reason says a system did not answer | Check that the other system is on. Then start the work again |
| A job is running for a long time | Look at the text below **Running**. If the number grows, wait. If it does not, click **Stop** and start again |
| You look for work that VEYRS starts by itself | See [Sync schedule](admin-schedule.md) and [Module jobs](admin-jobs.md) |
