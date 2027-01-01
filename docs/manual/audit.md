---
title: Audit Log
purpose: The diary of VEYRS. It shows who changed what, and when. Nobody can change or delete a line.
version: current
status: Verified
---

# Audit Log

> **Where to find it:** Reporting › Audit Log
>
> **Who can use it:** *Security Manager*, *Compliance Officer*, *Executive / CISO*, *Auditor* and administrators.

![The audit log, newest line first](img/audit.webp)

1. **Action.** Show only one kind of change.
2. **Object type.** Show only changes of one kind of thing, for example findings.
3. **When.** The date and the time.
4. **Actor.** The person or the program that did it.
5. **Changes.** What is different now.
6. **Export.** Save the list as a file, for example for an auditor.

## What it is for

Open this screen when you ask *who did this?* For example, somebody closed a finding, or a person has new rights. The answer is here. An auditor also uses it to check that people follow the rules.

## Find out who changed something

1. Open **Reporting › Audit Log**.
2. Click in **Object type** and choose from the suggestions, for example the word for findings.
3. The list gets shorter. Look for the name of the thing in **Object**.
4. Read **Actor** and **When**.
5. Read **Changes**. A crossed-out word is the old value. The word after it is the new one.

> [!TIP]
> You do not have to type. Click a blue word in **Action** or **Object**, and the list shows only lines of that kind.

## Give the list to an auditor

1. Set the filters, so that the list has only what the auditor asked for.
2. Click **Export** at the top right.
3. Choose the format. *PDF* is good for reading, *Excel* for sorting.

## What the columns mean

| Column | Meaning |
|---|---|
| **When** | Date and time. Click the title to sort |
| **Actor** | An e-mail address is a person. A name that starts with *agent* is a program |
| **Action** | What happened, in short technical words. *create* is new, *update* is changed, *delete* is removed |
| **Object** | The thing that changed |
| **Changes** | The old and the new value. The sign ∅ means empty |
| **IP** | The network address of the computer that was used |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty after you type a word | The filter needs the exact word. Clear it and choose one from the suggestions |
| You do not find an old change | Use **Next** at the bottom, or set a filter |
| A change that nobody can explain | Do not wait. Tell your security team, and change the password of that account |
| A line is wrong and you want to delete it | That is not possible, and that is the idea. Correct the thing itself: VEYRS writes a new line |
