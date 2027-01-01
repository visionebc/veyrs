---
title: Module jobs
purpose: The work that the modules do by themselves, again and again, with the time of the last run and the reason if it failed.
version: current
status: Verified
---

# Module jobs

> **Where to find it:** Settings › Platform › Module jobs
>
> **Who can use it:** only an administrator of the whole installation.

![The jobs of the modules, one of them failing](img/admin-jobs.webp)

1. **Need attention.** How many jobs have a problem. No text here means all is well.
2. **Status.** Whether the last run worked.
3. **Interval.** How often the job runs.
4. **Last run.** When it last started.
5. **Next due.** When it runs again.
6. **Last error.** Why it failed.

## What it is for

Many [modules](admin-modules.md) do small work all day, for example check deadlines or delete old files. You do not start these jobs. Open this page when a screen shows old data, or when [Diagnostics](admin-diagnostics.md) says that a job fails.

> [!NOTE]
> This page is not the same as [Jobs](jobs.md). *Jobs* shows work that people started. *Module jobs* shows work that repeats by itself.

## Find out why a job fails

1. Open **Settings › Platform › Module jobs**.
2. Look for a red **Failing** in **Status**.
3. Read the text below the name of the job. It says what the job does.
4. Read **Last error**. It says what went wrong, for example that another system did not answer.
5. Repair the cause.
6. Wait until the time in **Next due** and open the page again. The status changes to **OK** when the run worked.

You can see the history in the second table, **Latest runs**.

## What the columns mean

| Column | Meaning |
|---|---|
| **Module** | The part of VEYRS the job belongs to |
| **Duration** | How long the last run took |
| **Last success** | The last time it worked. An old date here is a bad sign |
| **Next due** | The next time it runs. You do not have to do anything |

## If something does not look right

| You see | Do this |
|---|---|
| One job is **Failing** | Read **Last error** and repair that system |
| All jobs are old | The program that starts them is stopped. Look at [Diagnostics](admin-diagnostics.md) and tell the person who runs the server |
| A job is not in the list | Its module is off. See [Modules](admin-modules.md) |
