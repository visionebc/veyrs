---
title: SLA & Policies
purpose: The rules that decide how long a problem may stay open, who is told when it is late, which team gets it and how the risk number is made.
version: current
status: Verified
---

# SLA & Policies

> **Where to find it:** Settings › Policies & automation › SLA & Policies
>
> **Who can use it:** managers, team leads, security engineers and auditors can read it. The *Security Manager* and the administrator can change it. Only the administrator deletes an SLA policy.

![The list of deadlines](img/policies.webp)

1. **Tabs.** Six kinds of rules. *SLA policies* are the deadlines.
2. **New SLA policy.** Add a deadline rule.
3. **Evaluate SLA now.** Check all deadlines at once, without waiting for the next automatic check.
4. **Applies when.** Which problems the rule is for.
5. **Fix within.** The time to solve the problem. *h* is hours, *d* is days.
6. **Priority.** The rule with the lowest number is tried first.

## What it is for

An **SLA** is a promise: "we solve this in so many days". VEYRS gives each [finding](findings.md) a date from these rules. Open this page when your company changes its promise, or when you ask yourself where a date comes from.

## Change a deadline

1. In the tab **SLA policies**, click the line of the rule, for example **Critical**.

![The form of one deadline rule](img/policies-edit.webp)

1. **Name.** What people see in the list.
2. **Priority.** Lower is checked first.
3. **Fix within.** Days or hours to solve it. Next to it: the time to look at it first (*Triage within*) and to check the repair (*Verify within*).
4. **Warn at.** At 75, VEYRS warns when 75 % of the time is used.
5. **Escalation ladder.** Who is told when the date has passed.
6. **Severity and the other boxes.** Which problems the rule is for. An empty group means "all".

To finish the change:

1. Write the new time in **Fix within**.
2. Click **Save**.

> [!WARNING]
> Saving calculates the date of **every open finding** again, not only of new ones. Some findings can be late at once.

## What the other tabs do

| Tab | Meaning |
|---|---|
| **Escalation** | The ladder of people who are told. The standard one goes from the team, to its manager, to the security manager, to the head of security |
| **Assignment rules** | Which team gets a new finding. If no rule fits, the team that owns the device gets it |
| **Risk profiles** | How much each part counts in the risk number. **Simulate** shows the effect without saving |
| **SLA events** | The history: which finding was warned or late, and when |
| **Upgrade paths** | Versions you must install on the way to a newer one |

> [!WARNING]
> **Re-score everything** in *Risk profiles* writes a new risk number on all open findings. Use **Simulate** first.

## If something does not look right

| You see | Do this |
|---|---|
| A finding has no date | No rule fits it. Keep one rule for everything, with a high priority number, like **Default** in the picture |
| A finding has the wrong date | A rule with a lower **Priority** number wins. Look from the lowest number upwards |
| Too many findings are late after a change | Open the rule again and give more time. The dates are calculated again |
| Findings have no team | See [Inventory](assets.md) and give each device a team |
