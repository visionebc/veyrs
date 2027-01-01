---
title: Remediation intelligence
purpose: Look up a security hole and see how to fix it, how long it takes and what stops during the work.
version: current
status: Verified
---

# Remediation intelligence

> **Where to find it:** Work › Remediation intelligence
>
> **Who can use it:** *Security Engineer*, *Security Manager* and *Auditor* can look. An auditor cannot write scripts.
>
> **If you do not see it:** an administrator turns on *Remediation intelligence* in [Settings › Modules](admin-modules.md).

![The answer for one CVE](img/remediation_plus.webp)

1. **CVE or finding id.** Type the public number of the hole, for example *CVE-2024-4577*.
2. **Look up.** Shows the answer below.
3. **Fixed versions.** The versions that do not have the hole any more.
4. **Recommended patch.** What you should install.
5. **Temporary mitigation.** What you can do today, until the update is installed.
6. **The source.** Where each answer comes from. *tenant guidance* means that your own company wrote it.

## What it is for

**Remediation** means repair. Before you plan a repair, you have questions: which version, how long, does the shop stop, how do I go back? This screen collects the answers on one page. Give it to the person who does the work.

## Look up a hole

1. Open **Work › Remediation intelligence**.
2. Type the CVE number and click **Look up**.
3. Read **Recommended patch** first.
4. Read **Potential downtime** and **Restart**. They say whether something stops.
5. Read **Verification**. It says how to check that the repair worked.

## Write a script for the repair

A **script** is a list of commands that a computer runs. VEYRS writes a first version for you. Go to the end of the page.

![The form to write a script](img/remediation_plus-generate.webp)

1. **Platform.** The system of the device, for example Linux or Windows.
2. **The fields.** The program to update, the version and the service to restart. A red star means that you must fill it in.
3. **Generate draft.** Writes the steps and the script, and opens them.
4. **Scripts for this finding.** Scripts that exist already. You see them only when you looked up a finding.

> [!NOTE]
> VEYRS never runs a script. A second person must approve it first. See [Remediation scripts](remediation_plus-scripts.md).

## What the lines mean

| Line | Meaning |
|---|---|
| **Affected versions** | The versions with the hole, in the technical form of the public list |
| **Vendor advisories** | Links to pages about the hole and its repair |
| **Workaround** | Another way to avoid the danger |
| **Estimated effort** | How much work it is |
| **Potential downtime** | How long something may stop |
| **Rollback considerations** | How to go back if it fails |
| **CISA KEV** | Whether criminals use this hole now |

## If something does not look right

| You see | Do this |
|---|---|
| A line has only a dash | Nobody has published an answer. Write your own in [Remediation guidance](remediation_plus-guidance.md) |
| The answer does not fit your company | Write your own answer. It replaces the public one |
| You want the scripts of one device | Copy **Finding ID** from the [finding](findings-item.md) and look it up here |
