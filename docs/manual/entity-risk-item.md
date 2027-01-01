---
title: One entity
purpose: The reasons behind the score of one person, computer or address. Each sign has its points, its time and its reason.
version: current
status: Verified
---

# One entity

> **Where to find it:** Security operations › Entity risk › click a name
>
> **Who can use it:** everybody who can read events, such as *SOC Analyst*. You only read here.
>
> **If you do not see it:** an administrator turns on *Security events* in [Settings › Modules](admin-modules.md).

![Why the score of one user is high](img/entity-risk-item.webp)

1. **Score.** The points of this entity now.
2. **Threshold.** The limit. Above it, the entity needs attention.
3. **Sources.** How many different rules or functions gave points.
4. **What makes up the score.** One bar for each sign. The light bar is the first value. The dark bar is what is left today.
5. **Contribution.** The points that this sign still gives.
6. **Reason.** What happened, in a few words.

## What it is for

Open this page when an entity is above its limit. It answers one question: *why?* If all points come from one source, it is often a false alarm. If they come from many sources, take it seriously.

## Decide if it is a real problem

1. Read **Reason** from the top. The strongest sign is first.
2. Look at **Time**. Signs that come close together belong together more often.
3. Go down to **Recent observations**. Click the buttons under **Evidence** to open the events.
4. Ask the person or the owner of the computer. Did they do this?
5. If they did not, open the alert in [Alerts](detection.md) and open a case from there.

Click **All entities** under the name to go back to the list.

## What the words mean

| Word | Meaning |
|---|---|
| **Original score** | The points on the day of the sign |
| **Contribution** | The points now. They get smaller with time |
| **Source** | Where the sign comes from, such as a rule, XDR or unusual behaviour |
| **Techniques** | The attack method, with its public number. See [ATT&CK coverage](detection-coverage.md) |
| **Evidence** | The events that prove the sign |

## If something does not look right

| You see | Do this |
|---|---|
| The score goes down, but nobody did anything | That is normal. Old signs lose weight |
| The same reason comes again every day | The rule is too strict, or the work is normal. See [Suppressions and exceptions](detection-tuning.md) |
| An evidence button finds no event | The event is older than the time that VEYRS keeps events |
