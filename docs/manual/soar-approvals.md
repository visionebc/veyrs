---
title: Playbook approvals
purpose: The questions that playbooks ask. A playbook waits here until a person says yes or no.
version: current
status: Verified
---

# Playbook approvals

> **Where to find it:** Security operations › Playbook approvals
>
> **Who can use it:** only a person with the role in the column *Role* can decide. The person who started the run cannot decide about it.
>
> **If you do not see it:** an administrator turns on *Security orchestration (SOAR)* in [Settings › Modules](admin-modules.md).

![The questions that wait for an answer](img/soar-approvals.webp)

1. **Due.** Until when somebody must answer.
2. **Playbook.** Which one asks. **Open run** shows what it did before.
3. **Question.** What it wants to do. **Details** shows the facts.
4. **Approve.** Yes, go on.
5. **Reject.** No, do not do it.

## What it is for

Some steps are too important for a machine, for example to block somebody. Then the playbook stops and asks. You see only a short question, but your answer has a real effect. Take the minute to read it.

## Answer a question

1. Read the **Question**.
2. Click **Details** and check the name or the address. Is it one of your own systems?
3. Click **Open run** if you want to know what happened before.
4. Click **Approve** or **Reject**.
5. Write a short **Comment**: why you decided this.
6. Confirm. The playbook continues, and your name is kept with the answer.

> [!WARNING]
> After **Approve**, the playbook does the next step at once. If you are not sure, ask a colleague first.

## What you can see in a line

| You see | Meaning |
|---|---|
| **Role** with an arrow | If the first role does not answer in time, the second one may answer |
| **Escalated** | The time has passed. Now the second role must answer |
| **Not your role** | You can read the question, but somebody else must answer |

## If something does not look right

| You see | Do this |
|---|---|
| No buttons | You do not have the role, or you started the run yourself. This is on purpose: two people must agree |
| The list is empty | Nothing waits. Look at [Runs](soar-runs.md) to see what is done |
| Nobody has the role | Ask an administrator to give it to somebody in [Roles](admin-roles.md) |
