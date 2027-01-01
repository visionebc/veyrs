---
title: Assessments
purpose: The list of your checks. In each one you go through the rules of a framework.
version: current
status: Verified
---

# Assessments

> **Where to find it:** Governance › Assessments
>
> **Who can use it:** roles that can read governance. Creating one needs a role such as *Compliance Officer*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The list of assessments](img/grc-assessments.webp)

1. **New assessment.** Start a new check.
2. **The name.** Click the line to open it and to work on it. See [One assessment](grc-assessments-item.md).
3. **Status.** *in_progress* is open. *complete* is closed and cannot be changed.
4. **Assessed.** How many rules already have an answer.

## What it is for

An **assessment** is a check of your company against one framework. You take the rules one by one and write if you follow them. Many companies do it once a year, before the auditor comes. The result shows what is missing.

## Start a new check

![The window to create an assessment](img/grc-assessments-new.webp)

1. **Framework.** The book of rules you check.
2. **Name.** For example "Yearly check 2027".
3. **Assessor.** The person who does the check.
4. **Scope.** What you check, in your own words. For example "the web shop and its payment system".
5. **Asset tags in scope.** Which devices belong to it. You can also write **Environments**, for example *production*.
6. **Create.** Start.

Do this:

1. Click **New assessment**.
2. Choose the framework and write the name.
3. Describe the **Scope**. A small scope is easier to finish.
4. Click **Create**. The new check is in the list, with no answers yet.
5. Click it and answer the rules.

> [!TIP]
> Start with a short framework or a small scope. A check with 93 rules needs several days and the help of different people.

## What the columns mean

| Column | Meaning |
|---|---|
| **Framework** | The book of rules |
| **Status** | Open or closed |
| **Assessed** | Answers given, and the number of all rules |
| **Assessor** | Who does the check |
| **Started** | The first day |

## If something does not look right

| You see | Do this |
|---|---|
| Your framework is not in the list of the window | Look in the **Framework library** of [GRC posture](grc.md) if it is installed |
| You must change a closed check | You cannot. Create a new one |
| No **New assessment** button | Your role can only read. Ask a *Compliance Officer* |
| Several checks of the same framework | That is fine. Use clear names, for example with the year |
