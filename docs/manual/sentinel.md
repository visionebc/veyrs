---
title: Sentinel
purpose: The attacks on your websites, with a score for each one and a proposal what to do.
version: current
status: Verified
---

# Sentinel

> **Where to find it:** Security operations › Sentinel
>
> **Who can use it:** *Security Manager*, *SOC Analyst*, *Detection Engineer*, *Executive* and *Auditor* can read. Only *Sentinel Approver* and *Organization Administrator* can decide.
>
> **If you do not see it:** an administrator turns on *Sentinel* in [Settings › Modules](admin-modules.md).

![The list of attacks](img/sentinel.webp)

1. **Run sweep now.** Read the newest records and calculate the scores again.
2. **The numbers.** The mode, the open attacks, the waiting actions and the share of wrong warnings.
3. **The tabs.** The open attacks, all attacks, and the actions.
4. **Filter.** Find an address or a computer.
5. **Score.** How serious it is, from 0 to 100. Start with the highest.
6. **WAF verdict.** How many attacks were blocked, and how many went **through**.

## What it is for

A **WAF** is a wall in front of your websites. It writes down each attack. Sentinel puts the attacks of one source together and checks if they hurt the server. Then it proposes what to do. Open this page to answer: *did something get through, and must we block it?*

## Check the most serious attack

1. Open **Active incidents**.
2. Find the line with the highest **Score**.
3. Look at **WAF verdict**. If something went **through**, continue now.
4. Click the line. Its page explains the score. See [One Sentinel incident](sentinel-item.md).

## Decide about an action

Click the tab **Proposals and executions**.

![The list of proposed actions](img/sentinel-actions.webp)

1. **Action.** What Sentinel wants to do, and against whom.
2. **Controls.** The 13 safety checks. All must be good.
3. **Effect.** What the action changed.
4. **Expires.** When the action ends by itself.
5. **Approve.** Yes, do it. **Reject** next to it says no.
6. **Roll back.** Take back an action that is already done.

> [!WARNING]
> **Approve** changes the real wall in front of your website. Check first that the address is not a client or a partner of yours.

After **Approve**, the checks run once more. If one is bad, nothing happens. You cannot approve your own proposal when another person can do it.

## What the score means

| Score | Meaning |
|---|---|
| 85 or more | Very serious. Act now |
| 70 to 84 | Sentinel recommends an action |
| 40 to 69 | Look at it |
| Below 40 | Only watch |

An administrator can change these limits.

## If something does not look right

| You see | Do this |
|---|---|
| **No incidents** | No attack was serious enough, or no records arrive. Check [Event sources](event-sources.md) |
| An action stays **Queued** | The part that does the work is not running. Look at **Responder** in the box at the top |
| The attack is your own security test | Open it, click **Decide** and choose **False positive** |
