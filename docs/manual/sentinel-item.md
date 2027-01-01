---
title: One Sentinel incident
purpose: Everything about one attack on a website. Why it has this score, what it touched and what was done.
version: current
status: Verified
---

# One Sentinel incident

> **Where to find it:** Security operations › Sentinel, then click a line
>
> **Who can use it:** everybody who can read Sentinel can look. Only *Sentinel Approver* and *Organization Administrator* can decide.
>
> **If you do not see it:** an administrator turns on *Sentinel* in [Settings › Modules](admin-modules.md).

![One attack with its score](img/sentinel-item.webp)

1. **Re-score.** Calculate the score again with the newest records.
2. **Propose action.** Suggest to do something against it.
3. **Decide.** Say what this is: real, over or a false alarm.
4. **Score breakdown.** Each reason and its points.
5. **Affected infrastructure.** The computers behind the website. **Unknown** means that nobody measured them.
6. **WAF and HTTP outcomes.** What the wall blocked, and how the website answered.

## What it is for

Here you find out if the attack worked. Three facts help: something went through, the website answered normally, and the server behaves differently. If all three are true, act now.

## Read what happened

![More facts about the attack](img/sentinel-item-actions.webp)

1. **CVE context.** If the attack uses a known hole, and if your server has this hole.
2. **Proposals, execution, verification and rollback.** Each action, and if it worked.
3. **Timeline.** Everything in the order of time.

**Explain (AI)** writes a short text about the attack. It is an opinion, not a proof.

## Propose an action

1. Click **Propose action**.
2. Choose the **Action**, for example **Block source IP**.
3. Write in **Note** why.
4. Click **Propose**. Sentinel runs its 13 safety checks and shows the result.
5. Another person approves it on the [Sentinel](sentinel.md) page.

## Close it

1. Click **Decide**.
2. Choose the **Status**.
3. For a false positive, write the reason. Sentinel asks for it.
4. Click **Save**.

## What the states mean

| Status | Meaning |
|---|---|
| **Open** | Nobody has decided yet |
| **Verifying** | An action was done, and you check if it helps |
| **Mitigated** | The attack is stopped |
| **Closed** | Finished |
| **False positive** | It was no attack |

## If something does not look right

| You see | Do this |
|---|---|
| **Recorded; denied by …** | A safety check said no. The name tells you which one. Often the address is on the never-block list |
| Many fields say **Unknown** | No measurements arrive. An administrator connects them in [Sentinel settings](sentinel-config.md) |
| The score looks too low | Click **Re-score**. New records can change it |
