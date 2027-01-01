---
title: Hunting templates
purpose: Ready ideas for a hunt. Each one has a sentence to check and a search that already works.
version: current
status: Verified
---

# Hunting templates

> **Where to find it:** Security operations › Threat hunting › Templates
>
> **Who can use it:** everybody who can read hunts can look. *SOC Analyst* and *Detection Engineer* can start a hunt from one.
>
> **If you do not see it:** an administrator turns on *Threat hunting* in [Settings › Modules](admin-modules.md).

![The ready ideas, by step of an attack](img/hunting-templates.webp)

1. **The group.** The templates are in the order of an attack: first looking around, then getting in, and so on.
2. **The search.** What VEYRS will look for. You do not have to understand it to start.
3. **Start hunt.** Make a hunt from this idea.

## What it is for

You want to look for attackers, but you do not know where to begin. Take one of these. Each template says in one sentence what an attacker does, and brings the search that shows it.

> [!NOTE]
> The searches are wide on purpose. They also show things that are normal. A result is a reason to look closer, not a proof.

## Start a hunt from a template

1. Open **Security operations › Threat hunting › Templates**.
2. Read the sentence under each title. Choose one that fits your company.
3. Click **Start hunt**. The form opens and is already filled in.
4. Change the title if you want.
5. Click **Create**. The page [One hunt](hunting-hunt.md) opens.
6. Click **Run** to see the first result.

A good first one is **Accounts signing in from many addresses**. It shows people whose password is perhaps used by somebody else.

## What the marks mean

| You see | Meaning |
|---|---|
| T1078 | The number of the attack method in the public ATT&CK list |
| TA0001 | The number of the step of the attack |
| **Custom** | Your company added this template |
| **Needs …** | The template needs a module that is off. It has no **Start hunt** button |

## If something does not look right

| You see | Do this |
|---|---|
| There is no **Start hunt** button | You may only read, or the template needs another module |
| The search finds hundreds of lines | Make the numbers in the search higher, for example *sources > 20*, and click **Run** again |
| The search finds nothing | Your records may not contain this. Ask which devices send [events](event-sources.md) |
