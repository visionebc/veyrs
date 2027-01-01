---
title: Cases
purpose: The list of investigations. A case puts everything about one security problem in one place, with one person and a time limit.
version: current
status: Verified
---

# Cases

> **Where to find it:** Security operations › Cases
>
> **Who can use it:** everybody who can read cases. *SOC Analyst* can also open and change them.
>
> **If you do not see it:** an administrator turns on *Case management* in [Settings › Modules](admin-modules.md).

![The open cases](img/cases.webp)

1. **New case.** Open a case yourself.
2. **Overdue.** How many cases are late.
3. **Status.** *Open* shows the cases that are not finished.
4. **Overdue only.** Tick it to see only the late ones.
5. **Case.** The number and the title. *Grouped automatically* means that VEYRS opened it.
6. **SLA.** The time limit. *Overdue* in red means that it has passed.

## What it is for

One attack often makes ten alerts. A **case** puts them together, so that one person has the whole story. VEYRS can open a case itself when an important alert comes. Look here for your work of today.

## Take a case

1. Open **Security operations › Cases**.
2. Tick **Overdue only** and click **Apply**. Start with these.
3. Remove the tick, choose **Unassigned** in **Assignee** and click **Apply**.
4. Click a case. The page [One case](cases-case.md) opens.
5. Click **Assign to me**.

## Open a case yourself

![The form for a new case](img/cases-new.webp)

1. **Title.** What happened, in a few words.
2. **Severity.** How serious it is. It sets the time limit.
3. **TLP.** With whom you may share it. See the table.
4. **Description.** What you know now. You can add more later.
5. **Open the case.** The case opens and the clock starts.

## What the words mean

| Word | Meaning |
|---|---|
| **P1 to P4** | The priority. P1 comes first |
| **On Hold** | The work waits for something. The time limit still counts |
| **TLP** | A colour that says who may read it. *Red* is only for the people named. *Clear* is for everybody |
| **PAP** | A colour that says what you may do with the information. *Red* means: do nothing that the attacker can see |
| **Mean time to acknowledge** | How long it takes until somebody takes a case |
| **Mean time to resolve** | How long it takes until there is an answer |

## If something does not look right

| You see | Do this |
|---|---|
| *Not acknowledged in time* | Nobody took the case. Open it and click **Assign to me** |
| Two cases about the same attack | Open the better one and click **Merge cases into this one** |
| A case that you did not open | VEYRS grouped alerts. An administrator can change this in [Case settings](cases-config.md) |
| **New case** is missing | Your role can only read cases |
