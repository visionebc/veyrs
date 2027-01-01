---
title: Dashboards
purpose: The state of your security in numbers and charts. It shows if things get better or worse, and where the most danger is.
version: current
status: Verified
---

# Dashboards

> **Where to find it:** Overview › Dashboards. The menu has one line for each tab: Executive, Technical and SLA.
>
> **Who can use it:** everybody who can read reports. That is almost every role.

![The Executive tab with the numbers of the last 90 days](img/dashboard.webp)

1. **Tabs.** *Executive* is the summary. *Technical* is about the kind of problems. *SLA* is about deadlines.
2. **Time range.** The last 30 days, 90 days, 6 months or year.
3. **Scope.** See the whole company or only one team. VEYRS remembers your choice.
4. **Include accepted risk.** Untick it to leave out problems that your company decided to live with.
5. **The five numbers.** The most important facts of today.
6. **Risk trend.** The average danger over time. A line that goes down is good.

## What it is for

Open this screen before a meeting, or at the start of the week. It answers: *are we safer than last month?* It also shows which devices need attention first. Nothing can break here: you only look.

## Check if things get better

1. Open **Overview › Dashboards**.
2. Click **90 d**. The charts change at once.
3. Look at **Risk trend**. A green arrow down means less danger than at the start.
4. Look at **Detected vs remediated**. Blue is new problems, green is repaired ones. More green than blue means you catch up.
5. Scroll to **Assets carrying the most risk**. Click a device to open its page.

## Look at one team only

1. Open the list **Scope** and choose the team.
2. A message says that you see one team. All numbers now belong to that team.
3. Choose **Whole estate** to see everything again.

## What the five numbers mean

| Number | Meaning |
|---|---|
| **Open findings** | Problems that nobody has closed yet. A [finding](findings.md) is one problem on one device |
| **Critical** | Open problems of the worst level |
| **Known exploited (KEV)** | Criminals already use these holes. Repair them first |
| **Average VEYRS risk** | The average danger of the open problems, from 0 to 100 |
| **SLA breached (open)** | Problems that are past their deadline. An **SLA** is the time allowed for the repair |

## The Technical tab

![The Technical tab](img/dashboard-technical.webp)

1. **Known exploited.** Problems that criminals already use.
2. **CVSS distribution.** How bad the holes are in general, from 0 to 10.
3. **EPSS distribution.** The chance that somebody uses a hole in the next 30 days. The bars on the right matter most.
4. **Top CWE.** The most common kinds of mistake. A **CWE** is the public number of a kind of mistake.
5. **Lifecycle state.** How many findings are new, in progress or closed.

This tab shows today, so it has no time range.

## The SLA tab

![The SLA tab](img/dashboard-sla.webp)

1. **Under an SLA.** Problems that have a deadline.
2. **Due within 3 days.** The work for this week.
3. **Breached & still open.** The deadline has passed. Ask the team what is wrong.
4. **SLA compliance.** How much is inside the deadline. The target is 90 %. Red means below 70 %.
5. **By severity.** The same, for each level.

An administrator sets the deadlines in [SLA & Policies](policies.md).

## If something does not look right

| You see | Do this |
|---|---|
| A message **Team view** | Your account belongs to some teams. You see only their numbers |
| The numbers are lower than yesterday | Look at **Scope** and **Include accepted risk**. One of them may hide part of the list |
| A chart is hard to read | Click **Show data** below it. You get the same numbers as a table |
| You need a chart in a presentation | Click **Export** on its card and choose a format |
