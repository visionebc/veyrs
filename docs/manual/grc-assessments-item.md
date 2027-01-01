---
title: One assessment
purpose: The place where you answer the rules of a framework one by one and give the result to an auditor.
version: current
status: Verified
---

# One assessment

> **Where to find it:** Governance › Assessments, then click a line
>
> **Who can use it:** roles that can read governance. Answering needs a role such as *Compliance Officer*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![An assessment with its answers](img/grc-assessments-item.webp)

1. **SoA PDF.** Save the *statement of applicability*: the list of all rules with your answers. **SoA CSV** and **SoA XLSX** are for a spreadsheet.
2. **Build audit package.** Make one file with the answers, the proofs and the problems.
3. **Take snapshot.** Keep a copy of the answers of today.
4. **Complete assessment.** Close the check.
5. **Result.** Show only one kind of answer. Click **Filter** after you choose.
6. **Assess.** Answer this rule. **History** shows the older answers.

## What it is for

Here you do the real work of a check. You read a rule, ask the right person, and write the answer. At the end you have a document that an auditor understands.

## Answer one rule

![The window to answer a rule](img/grc-assessments-item-assess.webp)

1. **Result.** Choose the answer.
2. **Justification.** Write why. Two sentences are enough.
3. **Evidence relied on.** Tick the proofs you used. This part appears only when there are proofs.
4. **Record.** Save the answer.

Do this:

1. In **Result**, choose the rules without an answer and click **Filter**.
2. Click **Assess** in the first line.
3. Choose the answer and write the reason.
4. Click **Record**. The numbers at the top change.
5. Continue with the next line.

You can answer a rule again until you close the check.

## Close the check

1. Look at **Not assessed** at the top. It should be 0.
2. Click **Complete assessment** and write a **Summary**.
3. Click **Mark complete**. VEYRS keeps a last copy, and the gaps become items that you can follow.
4. Click **Build audit package** if an auditor needs it. See [Audit packages](grc-packages.md).

> [!WARNING]
> After **Mark complete** nobody can change the answers. There is no way back.

## What the answers mean

| Result | Meaning | What you must write |
|---|---|---|
| **Implemented** | You follow the rule | A reason or a proof |
| **Partial** | You follow a part of it | A reason or a proof |
| **Not implemented** | You do not follow it | Best: what is missing |
| **Not applicable** | The rule does not concern you | Always a reason |

## If something does not look right

| You see | Do this |
|---|---|
| The answer is not saved | Write a **Justification** or tick a proof |
| No proofs to tick | Add one on the page of the rule. See [One control](grc-control.md) |
| No **Assess** button | The check is closed, or your role can only read |
| The scope is wrong | Click **Edit scope** |
