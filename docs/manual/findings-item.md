---
title: One finding
purpose: Everything about one security problem on one device: how dangerous it is, how to fix it, who does it and what happened so far.
version: current
status: Verified
---

# One finding

> **Where to find it:** Work › Findings, click a device, then **Open the finding**
>
> **Who can use it:** everybody who can read findings. Changing the state needs a role such as *Security Engineer*, *Security Manager* or *Team Lead*. Only an administrator can accept a risk.

![The page of one finding](img/findings-item.webp)

1. **✦ Explain** and **✦ Remediation.** The AI explains the problem or suggests how to fix it. The answer appears at the bottom of the page.
2. **Ticket.** Opens the work order of this finding. If there is none, the button says **Create ticket**.
3. **More.** Holds the actions you need less often: **Re-score…** and **Accept risk…**.
4. **Transition…** Changes the state, for example when the work is done.
5. **VEYRS risk.** How dangerous the problem is for you, from 0 to 100. **Why this score** shows where the number comes from.
6. **Context.** The device, the team that owns it and the date it must be ready (**SLA due**). If a firewall stops this attack today, the first line says it: **FortiGate IPS**. See [Compensating controls](env-rescores.md).

## What it is for

Open this page when you start to work on a problem, and again when you finish. A **finding** is one security hole on one device.

## Find out how to fix it

Scroll down. The fix is in the second part of the page.

![The fix plan and the history](img/findings-item-fix.webp)

1. **Fix plan.** **Best single target** is the version to install. In the picture, version 9.8 repairs three findings at once.
2. **History.** Everything that happened, with date and person.
3. **Why did this change?** The reason of every change of state.

## Say that the work is done

1. Click **Transition…**. A small window opens.

![The window to change the state](img/findings-item-transition.webp)

1. **Target state.** Choose **Remediated**. The finding must be **In Progress** first.
2. **Note (recorded in the audit trail).** Write what you did.
3. **Transition.** Saves the change. The finding shows the new state.

After the repair somebody checks it: choose **Verification**, then **Verified**, then **Closed**. If the problem is still there, choose **In Progress** again.

## Accept a risk instead of fixing it

Sometimes you cannot repair a device. An administrator can accept the risk for some time.

1. Click **More**, then **Accept risk…**.
2. Tick the protections that are in place, and write the **Reason**.
3. Choose a **Review date**. On that day the finding comes back.
4. Click **Accept risk**.

> [!WARNING]
> An accepted risk is not repaired. The hole is still open. Without a **Review date** nobody is reminded.

## What the states mean

| State | Meaning |
|---|---|
| **New** | Nobody has looked at it yet |
| **Triaged**, **Risk Assessed** | Somebody checked that it is real and how bad it is |
| **Assigned** | A team has to fix it |
| **In Progress** | Somebody is working on it |
| **Mitigation** | The danger is smaller for now, but the hole is not repaired |
| **Remediated** | The repair is done, and waits for a check |
| **Verification**, **Verified** | The check is running, or it confirmed the repair |
| **Closed** | Finished |
| **Deferred** | Moved to later |
| **False Positive**, **Duplicate** | Not a real problem, or the same problem twice |
| **Accepted Risk**, **Exception** | You decided to live with it |

## If something does not look right

| You see | Do this |
|---|---|
| A message says that the change of state is not possible | You cannot skip steps. Go to the next state in the order of the table |
| **False Positive** is refused on an assigned finding | Choose **Deferred**, then **Triaged**, then **False Positive** |
| **Fix plan** shows no version | No repaired version is known. Look at [Remediation intelligence](remediation_plus.md) for another way |
| The number is too high for this device | A protection may be missing in the calculation. See [Compensating controls](env-rescores.md) |
