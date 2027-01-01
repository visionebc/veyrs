---
title: Policies
purpose: The written security rules of your company, with their versions and the date of the next review.
version: current
status: Verified
---

# Policies

> **Where to find it:** Governance › Policies
>
> **Who can use it:** roles that can read governance. A *Compliance Officer* writes policies. Only an *Organization Administrator* approves or retires them.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The list of policies](img/grc-policies.webp)

1. **New policy.** Write a new one.
2. **The title.** Click the line to read the policy.
3. **Status.** How far it is.
4. **In force.** The version that everybody must follow now. A line means there is none yet.
5. **Next review.** When somebody must read it again. *Overdue* means the date has passed.

## What it is for

A **policy** is a rule that your company writes for itself, for example "every laptop is encrypted". Auditors ask for three things: the text, who approved it, and when you last read it. This screen keeps all three.

## Write a policy

![The window to write a policy](img/grc-policies-new.webp)

1. **Title.** For example "Mobile phone policy".
2. **Owner.** The person who takes care of it.
3. **Review every (days).** 365 is once a year.
4. **Controls.** The rules of a framework that it answers, for example `iso-27001:A.5.1`. You can leave it empty.
5. **Text (Markdown).** The policy. A line that starts with `#` is a heading.
6. **Create.** Save it as a draft.

## Approve a policy

![The page of one policy](img/grc-policies-policy.webp)

1. **New version.** Change the text. The version in force stays valid until the new one is approved.
2. **Approve version.** Put this version in force.
3. **Retire.** End the policy.
4. **Controls.** The rules of a framework that it answers.
5. **The versions.** Every text with its author and date.

Do this:

1. The author opens the policy and clicks **Submit for review**.
2. Another person opens it and reads the text.
3. That person clicks **Approve version**. The policy is in force, and the date of the next review starts.

> [!NOTE]
> The author cannot approve their own text. Two people must see every policy.

> [!WARNING]
> **Retire** is final. A retired policy cannot get a new version. You would have to write a new policy.

## What the states mean

| Status | Meaning |
|---|---|
| **draft** | Somebody is writing it |
| **in_review** | It waits for approval |
| **approved** | It is in force |
| **retired** | It is not valid any more |

## If something does not look right

| You see | Do this |
|---|---|
| *Overdue* | Read the text again. Click **New version**, write what changed, and get it approved |
| You cannot approve | You wrote it, or your role has no right to do it |
| Your change is not in force | The new version still needs **Submit for review** and an approval |
| A rule in **Controls** is not accepted | Write the framework, a colon and the number, like the example in the field |
