---
title: One framework
purpose: The rules of one framework, with the state of each rule and the proof that belongs to it.
version: current
status: Verified
---

# One framework

> **Where to find it:** Reporting › Compliance, then click a framework. If your company uses Governance, [another page](grc-framework.md) opens instead.
>
> **Who can use it:** everybody who can read compliance. The button **Refresh signals** needs a *Compliance Officer* or an administrator.

![The rules of one framework](img/compliance-item.webp)

1. **Refresh signals.** VEYRS looks at its own data again and updates the column **Signal**.
2. **Coverage.** How many of the rules that count for you are done, in percent.
3. **State.** How far you are with this rule. A person decides it, never VEYRS.
4. **Signal.** What VEYRS sees in its own data about this rule.
5. **Evidence.** How many proofs are saved for this rule.
6. **Chain.** Shows the proofs of this rule and what they belong to, as technical text.

## What it is for

Use this page before an audit. It shows which rules you follow, which are half done, and where the proof is missing. A rule is called a **control** here.

## Prepare for an audit

1. Open **Reporting › Compliance** and click the framework.
2. Look at **Coverage**. This is the short answer for your manager.
3. Click the column title **State**. Controls with the same state come together.
4. Look for *Implemented* with **0** in **Evidence**. An auditor will ask for that proof.
5. Click **Export** on the card **Controls** to save the list.

## See what VEYRS knows by itself

1. Click **Refresh signals**. VEYRS reads your devices, findings and tickets again.
2. Read the column **Signal**.
3. If it does not agree with **State**, talk to the person who is responsible.

> [!NOTE]
> A signal never changes a state. VEYRS can count devices, but only a person can say that a rule is done.

## What the states mean

| State | Meaning |
|---|---|
| **Implemented** | You do it |
| **Partial** | You do a part of it |
| **Planned** | You decided to do it, but it has not started |
| **Not Assessed** | Nobody has looked at it yet |
| **Not Applicable** | This rule is not for you. It does not count in **Coverage** |

*manual* in the column **Signal** means that VEYRS cannot measure this rule. A person must check it.

## If something does not look right

| You see | Do this |
|---|---|
| **Coverage** is very low | Look how many controls are *Not Assessed*. They count as not done |
| **Partial catalogue** at the top | VEYRS shows only short titles. Read the full text at the publisher |
| You cannot change a state here | States are set in [Governance](grc.md). Ask an administrator if your company uses it |
