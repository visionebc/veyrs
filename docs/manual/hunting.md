---
title: Threat hunts
purpose: The list of searches for attackers that no alarm has found. Each line is one question, who works on it and what came out.
version: current
status: Verified
---

# Threat hunts

> **Where to find it:** Security operations › Threat hunting › Hunts
>
> **Who can use it:** everybody who can read hunts, for example *Security Manager*. *SOC Analyst* and *Detection Engineer* can also start and change them.
>
> **If you do not see it:** an administrator turns on *Threat hunting* in [Settings › Modules](admin-modules.md).

![The list of hunts](img/hunting.webp)

1. **New hunt.** Start a search of your own.
2. **Quick pivot.** Look for one address, name or file everywhere. See [Quick pivot](hunting-pivot.md).
3. **Status.** Show only the hunts in one state.
4. **Search hunts.** Find a hunt by its words. The box next to it finds one attack method by its number, for example T1110.
5. **A hunt.** The title, and under it the idea to check. Click it to open [One hunt](hunting-hunt.md).
6. **Outcome.** What the team found, when the hunt is finished.

## What it is for

Alarms only find what somebody has described before. A **hunt** looks for the rest. You start with an idea, for example "a stolen password is used at night". Then you check the records of your computers and write down what you found. Look here to see what was already checked, and what is still open.

> [!TIP]
> **ATT&CK** is a public list of the methods that attackers use. Each method has a number, for example T1078, *use of a real account*. The number helps you to find similar hunts.

## Start a hunt

![The form for a new hunt](img/hunting-new.webp)

1. **Title.** A few words that others understand.
2. **Hypothesis.** Your idea in one sentence: "If this happens, we will see that".
3. **Start from a template.** A ready idea with a ready search. Leave **None** if you have your own.
4. **ATT&CK techniques.** The numbers of the attack methods, if you know them.
5. **Create.** The hunt opens as a draft.

Then do this:

1. Click **Start hunting** on the page of the hunt. The state changes to **Active**.
2. Search, keep the proof and write notes. [One hunt](hunting-hunt.md) shows how.

## Find an old hunt

1. Choose **Concluded** in **Status**.
2. Write one word in **Search hunts**.
3. Click **Apply**.
4. Click the hunt. Its proof and its notes are still there.

## What the states and outcomes mean

| You see | Meaning |
|---|---|
| **Draft** | Written down, but nobody works on it yet |
| **Active** | Somebody is searching now |
| **Concluded** | Finished, with an outcome |
| **True positive** | The idea was right: something bad happened |
| **No finding** | You searched and found nothing bad |
| **Inconclusive** | The records are not enough to say yes or no |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Choose **Any** in **Status**, empty both boxes and click **Apply** |
| There is no **New hunt** button | You may only read. Ask an administrator for a role such as *SOC Analyst* |
| You do not know what to search | Start with [Hunting templates](hunting-templates.md) |
