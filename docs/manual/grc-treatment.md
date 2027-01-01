---
title: Risk treatment
purpose: What you do about each risk, who does it and by when.
version: current
status: Verified
---

# Risk treatment

> **Where to find it:** Governance › Risk treatment
>
> **Who can use it:** roles that can read governance. Changing a plan needs a role such as *Compliance Officer*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The list of plans](img/grc-treatment.webp)

1. **New plan.** Write a plan for a risk.
2. **The risk.** Click it to open the risk.
3. **Strategy.** The kind of answer to the risk.
4. **Status.** How far the plan is. *Overdue* means the date has passed.
5. **Progress.** How many of the steps are done.
6. **Edit.** Change the plan or mark steps as done.

## What it is for

A **risk** is something bad that can happen, for example "a laptop gets lost". You keep the risks in the [Risk register](risks.md). Here you write what you do about them. Open this screen in your monthly meeting and look at the plans that are late.

## Write a plan

1. Click **New plan**.
2. Choose the **Risk**.
3. In **Plan**, write the idea in a few words, for example "Encrypt every laptop".
4. Choose the **Strategy**, the **Owner** and the date in **Due**.
5. In **Actions**, write one step in each line.
6. Click **Create**. The plan is in the list.

## Mark a step as done

![The window to change a plan](img/grc-treatment-new.webp)

1. **Strategy.** Change it if you decided something else.
2. **Status.** Choose how far the plan is.
3. **Due.** The last day.
4. **Actions.** Put `[x]` before each step that is done.
5. **Save.** Keep the change.

Do this:

1. Click **Edit** in the line of the plan.
2. Write `[x]` before the step, for example `[x] Switch on disk encryption`.
3. When every step is done, choose *Done* in **Status**.
4. Click **Save**. The bar in **Progress** grows.

## What the words mean

| Strategy | Meaning | Example |
|---|---|---|
| **Mitigate** | Make the risk smaller | Install updates every week |
| **Transfer** | Another company carries it | Buy insurance |
| **Avoid** | Stop the thing that causes it | Switch off an old server |
| **Accept** | Live with it, and know it | The repair costs more than the damage |

| Status | Meaning |
|---|---|
| **planned** | Nobody has started |
| **in_progress** | Somebody works on it |
| **done** | Finished |
| **cancelled** | You decided not to do it |

## If something does not look right

| You see | Do this |
|---|---|
| The risk is not in the list of the window | Write it first in the [Risk register](risks.md) |
| Progress is 0 %, but work is done | Put `[x]` before the finished steps and save |
| *Overdue* | Talk to the owner. Finish the plan, or choose a new date that is real |
