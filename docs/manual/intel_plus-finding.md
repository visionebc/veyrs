---
title: Why a finding has its score
purpose: Shows each fact that raised or lowered the risk of one finding, and the dates behind it.
version: current
status: Verified
---

# Why a finding has its score

> **Where to find it:** open [One finding](findings-item.md) and click **Every factor and the timeline**
>
> **Who can use it:** everybody who can read findings.

![The dates and the score of one finding](img/intel_plus-finding.webp)

1. **Finding detail.** Go back to the finding, where you do the work.
2. **Timeline.** The dates of the hole, and the day VEYRS found it on your device.
3. **Weighted base.** The points of the main facts, before the special ones.
4. **Final score.** The risk from 0 to 100. It never goes above 100.
5. **Effect.** How many points each fact adds or removes. A long bar is a strong fact.
6. **Evidence.** Where the fact comes from.

## What it is for

Somebody always asks: *why is this one first?* This page gives the answer, fact by fact. Use it when a team does not agree with a score, or when you prepare a report. You cannot change anything here.

## Explain a score to a team

1. Open the finding and click **Every factor and the timeline**.
2. Read the line under the boxes. For example: "Exposed for 29 days while exploitation was known".
3. In **Priority breakdown**, look for the longest bars in **Effect**.
4. Read their names and the **Evidence**. These are your reasons.

## Check if a fact is wrong

1. Look at the lines of the group *Business* and *Exposure*. They come from your own inventory.
2. If one is wrong, open the device in the [Inventory](assets.md).
3. Correct it there, for example how important the device is.
4. VEYRS calculates the score again.

## What the groups mean

| Group | What it looks at |
|---|---|
| **Technical** | How bad the hole is in general |
| **Exploitability** | How easy and how likely an attack is |
| **Business** | How important the device is for you |
| **Exposure** | Who can reach the device, for example the internet |
| **Context** | Other facts, for example protections you have |

> [!NOTE]
> "Counted once under …" means that two facts say the same thing. VEYRS counts only one, so the score stays fair.

## If something does not look right

| You see | Do this |
|---|---|
| "Stored score differs: re-score to refresh" | A fact changed after the last calculation. Open the finding and click **Re-score…** |
| The final score is 100, but the points add up to more | 100 is the highest number |
| A server that nobody uses has a high score | Correct its importance in the [Inventory](assets.md) |
