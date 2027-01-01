---
title: Import Sigma rules
purpose: Bring in detection rules that other people wrote. VEYRS translates them and tells you when it cannot.
version: current
status: Verified
---

# Import Sigma rules

> **Where to find it:** Security operations › Detection rules › Import Sigma
>
> **Who can use it:** roles that can write rules, such as *Detection Engineer*.
>
> **If you do not see it:** an administrator turns on *Detection and alerts* in [Settings › Modules](admin-modules.md).

![A Sigma rule and its translation](img/detection-sigma.webp)

1. **Sigma YAML.** Paste the text of the rule here.
2. **Compile (preview).** Shows the translation. VEYRS does not save anything.
3. **Import as drafts.** Saves the rules as drafts.
4. **The result.** The name and the severity of the rule.
5. **The translation.** The search that VEYRS uses.

## What it is for

**Sigma** is a common format to share detection rules. Many people publish rules in this format. With this screen you use their work and do not write each rule yourself.

## Import a rule

1. Copy the text of a Sigma rule.
2. Open **Security operations › Detection rules** and click **Import Sigma**.
3. Paste the text into **Sigma YAML**. For several rules, put a line with `---` between them.
4. Click **Compile (preview)**. The translation appears under the buttons.
5. Read it. Does it look for the right thing?
6. Click **Import as drafts**. VEYRS says how many drafts it made and opens the draft.
7. Test the rule and send it to review. See [One rule](detection-rule.md).

> [!NOTE]
> An imported rule does not make alerts yet. It is a draft, like a rule that you write yourself.

## What the words mean

| Word | Meaning |
|---|---|
| **Logsource** | The type of system that the rule is for, such as Windows |
| **Field mapping** | The name of a field in Sigma and its name in VEYRS |
| **Supported logsources and fields** | The table of everything that VEYRS can translate |

## If something does not look right

| You see | Do this |
|---|---|
| VEYRS refuses the rule | Read the reason. VEYRS does not guess: it refuses what it cannot translate exactly |
| An error about the text | The spaces at the beginning of the lines are important. Copy the rule again |
| The rule never finds anything | Check that a source of this type sends events in [Sources health](event-sources.md) |
