---
title: Detection rules
purpose: The list of rules that make alerts. A rule says what is suspicious and how often VEYRS looks for it.
version: current
status: Verified
---

# Detection rules

> **Where to find it:** Security operations › Detection rules
>
> **Who can use it:** everybody who can read alerts. Only roles such as *Detection Engineer* can write and change rules.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![The rules and their state](img/detection-rules.webp)

1. **New rule.** Write your own rule.
2. **Import Sigma.** Bring in rules that other people wrote. See [Import Sigma rules](detection-sigma.md).
3. **Performance.** See which rules are slow or noisy. See [Rule performance](detection-performance.md).
4. **Suppressions and exceptions.** Stop false alarms. See [Suppressions and exceptions](detection-tuning.md).
5. **Status.** How far the rule is on its way.
6. **Running.** *On* means that the rule works now.

## What it is for

VEYRS only finds what a rule looks for. Use this list to see which rules work, which wait for a check, and which never find anything. A new rule needs a test and an approval before it works. This stops bad rules.

## Start with ready rules

1. Click **Install starter rules**. Only administrators can do this. The rules are in the list, but switched off.
2. Click a rule and read **What it detects**.
3. Click **Switch on** if it fits your company.
4. Look at [Alerts](detection.md) the next day. If there is too much noise, switch it off again.

To write your own rule, see [One rule](detection-rule.md).

## What the states mean

| Status | Meaning |
|---|---|
| **Draft** | Somebody is writing it |
| **Testing** | The author tries it with old events |
| **Review** | It waits for the check |
| **Approved** | It is good, but does not work yet |
| **Deployed** | It is in use |
| **Monitoring** | It is in use and somebody watches the results |
| **Tuning** | Somebody improves it. The old version still works |
| **Retired** | Nobody uses it now |

## What the columns mean

| Column | Meaning |
|---|---|
| **Type** | How the rule thinks. For example, *VQL threshold* counts events |
| **Severity** | How serious its alerts are. *Risk only* gives points, but no alert |
| **ATT&CK** | The attack method that it finds, with its public number |
| **Hits** | How often it found something |
| **Last run** | When VEYRS used it last |

## If something does not look right

| You see | Do this |
|---|---|
| A rule is *Deployed*, but **Running** is *Off* | Open it and click **Switch on**. If VEYRS switched it off, look at [Rule performance](detection-performance.md) first |
| A rule has zero hits | That can be good. Test it with a longer time to be sure |
| **New rule** is missing | Your role can only read rules |
