---
title: ATT&CK coverage
purpose: A map of known attack methods. The colours show which ones your rules can find and which ones they cannot.
version: current
status: Verified
---

# ATT&CK coverage

> **Where to find it:** Security operations › ATT&CK coverage
>
> **Who can use it:** everybody who can read alerts. You only read here.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![The map of attack methods](img/detection-coverage.webp)

1. **Techniques covered.** How many methods at least one rule can find.
2. **Include rules that are switched off.** Shows what you would have if all rules worked.
3. **The colours.** White is no rule. The darkest blue is three rules or more.
4. **A column.** One goal of the attacker, for example *Reconnaissance*: to collect information.
5. **A box.** One method with its public number. Click it to see the rules.

## What it is for

**ATT&CK** is a public list of the ways that attackers work. Each way is a **technique** and has a number, such as T1110 for guessing passwords. Use this map to answer: *what would we not see?* It also helps to choose the next rule.

> [!TIP]
> Nobody covers everything. Start with the methods that fit your company, not with the number at the top.

## Find a gap and close it

1. Open **Security operations › ATT&CK coverage**.
2. Look for a white box that is important for you.
3. Click it. Under the map you read **No rule covers this technique.**
4. Tick **Include rules that are switched off**. If the box gets a colour, a rule already exists.
5. Open [Detection rules](detection-rules.md) and switch that rule on.
6. If there is no rule, write one or [import one](detection-sigma.md).

## What you see on the map

| You see | Meaning |
|---|---|
| **0/12** under a column | None of the 12 methods in this column has a rule |
| The same method in two columns | Attackers use it for two goals |
| A light blue box | One rule finds it |
| A dark blue box | Several rules find it |

A rule for a small variation of a method also counts for the method itself.

## If something does not look right

| You see | Do this |
|---|---|
| Some columns are missing | Move the map to the right |
| Everything is white | No rule is on. Start with **Install starter rules** in [Detection rules](detection-rules.md) |
| Your new rule is not on the map | Open the rule and check that it has an ATT&CK number and is switched on |
