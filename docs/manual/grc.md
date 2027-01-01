---
title: GRC posture
purpose: Shows how far you are with each set of security rules, for example ISO 27001.
version: current
status: Verified
---

# GRC posture

> **Where to find it:** Governance › GRC posture
>
> **Who can use it:** roles that can read governance, for example *Compliance Officer*, *Security Manager*, *Executive* or *Auditor*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The list of frameworks with your progress](img/grc.webp)

1. **Tabs.** **Posture** is your progress. **Framework library** is the list of rules. **Automatic evidence** is what VEYRS measures.
2. **The framework.** Click it to see its rules. See [One framework](grc-framework.md).
3. **Assessed.** How many rules somebody already checked.
4. **Claimed implemented.** The part that your people marked as done.
5. **Measured by VEYRS.** How many rules VEYRS can check with its own data.
6. **With fresh evidence.** How many rules have a proof that is still valid.

## What it is for

Customers, laws and auditors ask you to follow rules. A **framework** is a book of such rules. Each rule is a **control**. This screen shows how many controls you checked and how many you can prove. Open it before a meeting with an auditor, or to choose what to check next.

> [!NOTE]
> The percentage is what *you* said, not a certificate. Only an auditor can say that you follow a framework.

## Start with one framework

1. Open **Governance › GRC posture**.
2. Choose one framework. If you do not know which, ask who signs your contracts.
3. Click its name and read the first controls.
4. Create a check of all controls in [Assessments](grc-assessments.md).

## The Framework library tab

![The books of rules that VEYRS knows](img/grc-library.webp)

1. **Framework library.** Open this tab to see every framework.
2. **The name.** Click it to see its controls.
3. **Controls.** How many rules it has.
4. **Text.** *Full public text* has the original words. The others have only the number and a short description by VEYRS.
5. **Installed.** *Yes* means you can use it.

Some books are not free. For those you buy the original text from the publisher.

## The Automatic evidence tab

![What VEYRS measured by itself](img/grc-evidence.webp)

1. **Automatic evidence.** Open this tab to see the measurements.
2. **Record evidence now.** Save the result of today. VEYRS also does it by itself every six hours.
3. **Result.** If the data helps you or not.
4. **Summary.** What VEYRS found, in one sentence.
5. **Coverage.** How many of your devices, people or findings it could look at.

**Evidence** is a proof. Saving it never changes the state of a control. A person decides that.

## What the results mean

| Result | Meaning |
|---|---|
| **Supporting** | The data shows that you follow the rule |
| **Contradicting** | The data shows a problem |
| **Insufficient coverage** | VEYRS sees too little to say something |
| **Informational** | A fact to read, neither good nor bad |
| **Unavailable** | VEYRS has no data for this. Add a proof by hand |
| **Module off** | A part of VEYRS that measures this is off |

## If something does not look right

| You see | Do this |
|---|---|
| Every framework shows 0 % | Nobody checked anything yet. Create an [assessment](grc-assessments.md) |
| A result is *Contradicting* | Read **Summary**. Solve that problem, then click **Record evidence now** |
| **Needs a module** shows a number | An administrator can turn that module on in [Settings › Modules](admin-modules.md) |
| No **Record evidence now** button | Your role can only read. Ask a *Compliance Officer* |
