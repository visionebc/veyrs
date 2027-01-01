---
title: Playbook runs
purpose: The diary of all playbooks. Each line is one time that a playbook worked, and how it ended.
version: current
status: Verified
---

# Playbook runs

> **Where to find it:** Security operations › Playbook runs
>
> **Who can use it:** *Security Manager*, *SOC Analyst* and *Auditor* can read. *Detection Engineer* can stop a run. Only an *Organization Administrator* can undo one.
>
> **If you do not see it:** an administrator turns on *Security orchestration (SOAR)* in [Settings › Modules](admin-modules.md).

![The list of runs](img/soar-runs.webp)

1. **Playbook.** Show only the runs of one playbook.
2. **State.** Show only one state, for example the failed ones.
3. **Started.** When it began. Click the line to open it.
4. **State.** Where it is now. See the table below.
5. **Error.** Why it stopped.

## What it is for

A playbook works alone. Here you check what it really did. Open this page after an alert, to see which steps are already done. Open it also when something failed.

## Look at one run

![One run that waits for a person](img/soar-runs-one.webp)

1. **Cancel run.** Stop it now.
2. **The waiting step.** The colours show what is done and where it stands.
3. **Steps.** Each step with its time and its result.

To find out why a run failed:

1. Choose **failed** in the list of states.
2. Click the line.
3. Find the step with the error in **Steps**.
4. Open **Input / output** of this step. It shows what went in and what came out.

> [!WARNING]
> **Cancel run** stops at once, without a question. The steps that are done stay done.

## Undo a run

After a run has ended, an *Organization Administrator* sees **Undo internal changes**. It takes back what the playbook changed inside VEYRS. It does not take back messages, or changes in other systems.

## What the states mean

| State | Meaning |
|---|---|
| **queued** | It waits for its turn |
| **running** | It works now |
| **waiting** | It waits for a time or for an answer |
| **waiting for approval** | A person must say yes or no. Open [Approvals](soar-approvals.md) |
| **succeeded** | All steps are done |
| **failed** | A step did not work |
| **cancelled** | A person stopped it |
| **stopped** | An administrator stopped all playbooks |

## If something does not look right

| You see | Do this |
|---|---|
| A run waits for hours | Somebody must approve it. The run page says which role |
| Many runs failed with the same error | The cause is in the [playbook](soar-editor.md) or in a system that it uses |
| A run is missing | Old runs are removed after some months. See [SOAR settings](soar-config.md) |
