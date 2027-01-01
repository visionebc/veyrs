---
title: Behaviour of one entity
purpose: The normal behaviour of one person or computer, and everything that was different.
version: current
status: Verified
---

# Behaviour of one entity

> **Where to find it:** Security operations › Behaviour analytics › Entities, then click a name
>
> **Who can use it:** *Security Manager* and *SOC Analyst* can read. *Detection Engineer* can also decide and change.
>
> **If you do not see it:** an administrator turns on *User and entity behaviour analytics* in [Settings › Modules](admin-modules.md).

![The page of one person](img/ueba-entity.webp)

1. **Entity risk.** Opens the risk points of this one from all parts of VEYRS. See [Entity risk](entity-risk-item.md).
2. **Peer group and sensitivity.** Its department, and if it is especially important.
3. **Profile.** What VEYRS learned: the usual computers, places and hours.
4. **Anomaly timeline.** The unusual things of the last 14 days, day by day.

## What it is for

You have a name with a high risk. This page answers: *what was different, and is that bad?* Compare the unusual things with **Profile**. Then decide.

## Read the unusual things

![The chart and the list of unusual things](img/ueba-entity-anomalies.webp)

1. **Feature.** What the chart shows, for example sign-ins or sent data. The chart compares what happened with what is normal.
2. **Anomalies.** What was seen, when, and how far it is from normal.
3. **Dismiss.** You looked at it, and it is nothing. **Known good** next to it goes further: it is normal, also next time.

## Decide about one of them

- It is real: open a [case](cases.md), and do not dismiss it.
- It happened once and was harmless: click **Dismiss**. **Reopen** brings it back.
- It will happen again and is normal: click **Known good** and follow these steps.

1. Look at **Only for**. Leave it ticked to allow only this country or this computer.
2. Write the **Reason**, for example "works from the new office".
3. Choose a day in **Expires**, if it is not for ever.
4. Click **Suppress**. The same thing adds no risk any more. It moves to [Known-good behaviour](ueba-suppressions.md).

## Tell VEYRS who is important

1. Write the department in **Peer group (department or team)**.
2. Tick **Sensitive entity** for people and computers with important data.
3. Click **Save**.

## What the chart shows

| Line | Meaning |
|---|---|
| **Observed** | What really happened |
| **Baseline median** | What is normal at this hour of this day of the week |
| **Anomaly threshold** | Above this line, VEYRS calls it unusual |

## If something does not look right

| You see | Do this |
|---|---|
| **No data for this feature yet.** | Choose another **Feature**. This one has no records |
| The risk is still high after **Dismiss** | Wait for the next calculation |
| There is no **Dismiss** button | You may only read. Ask a *Detection Engineer* |
