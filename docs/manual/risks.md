---
title: Risk Register
purpose: The list of dangers that no scanner finds: suppliers, people, contracts and processes.
version: current
status: Verified
---

# Risk Register

> **Where to find it:** Work › Risk Register
>
> **Who can use it:** everybody who can read the register. Adding and changing needs the role *Compliance Officer*, *Security Manager* or *Executive / CISO*.
>
> **If you do not see it:** an administrator turns it on in [Settings › Risk register](admin-riskregister.md).

![The risk register](img/risks.webp)

1. **How a risk is scored.** Explains the numbers from 1 to 5.
2. **Add a risk.** Write a new risk.
3. **The four numbers.** What needs your attention. **Nobody accountable** should be zero.
4. **Search and filters.** Type a word and press Enter. Or click a button, for example **Mine**.
5. **Inherent.** How big the danger is without any protection.
6. **Accountable.** The one person who answers for it.

## What it is for

Some dangers are not in a computer. Example: *only one person knows how to restore the database*. The register keeps such dangers in one place. Each one has a responsible person and a date for the next look. Use it before a management meeting or an audit.

## Add a risk

Click **Add a risk**. This window opens.

![The window for a new risk](img/risks-add.webp)

1. **What could go wrong.** One sentence that everybody understands.
2. **Treatment.** What you decided to do. Leave **pending** if nobody has decided yet.
3. **Likelihood** and **Impact.** Choose from 1 to 5. VEYRS multiplies them.
4. **Review again on.** The day to look at it again.
5. **Treatment plan.** What you do against it.
6. **Add to the register.** Saves the risk and opens [its page](risks-item.md). Name the responsible person there.

## Find risks that nobody looks after

1. Click **Nobody accountable**. Only risks without a responsible person stay.
2. Click a line and name a person.
3. Go back and click **Review overdue**. These risks have a date in the past.

## What the numbers mean

| Value | Meaning |
|---|---|
| **Likelihood** 1 to 5 | From *Rare* to *Almost certain* |
| **Impact** 1 to 5 | From *Negligible* to *Severe* |
| 15 to 25 | **Critical** |
| 10 to 14 | **High** |
| 5 to 9 | **Medium** |
| 1 to 4 | **Low** |
| **Residual** | The danger that stays after your protections. A line means that nobody has checked it |

## What the treatments mean

| Treatment | Meaning |
|---|---|
| **pending** | Not decided yet |
| **mitigate** | Make the danger smaller |
| **accept** | Live with it |
| **transfer** | Give it to somebody else, for example an insurance |
| **avoid** | Stop doing the dangerous thing |

## If something does not look right

| You see | Do this |
|---|---|
| The search does nothing | Press Enter after the word |
| A date in red | The review is late. Open the risk, look at it and set a new date |
| The orange word *Nobody* | Open the risk and name a person |
