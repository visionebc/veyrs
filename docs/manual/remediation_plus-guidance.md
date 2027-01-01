---
title: Remediation guidance
purpose: The answers of your own company on how to fix a security hole. They replace the public ones.
version: current
status: Verified
---

# Remediation guidance

> **Where to find it:** Settings › Policies & automation › Remediation guidance
>
> **Who can use it:** *Security Engineer* and *Security Manager* can write. An *Auditor* can read.
>
> **If you do not see it:** an administrator turns on *Remediation intelligence* in [Settings › Modules](admin-modules.md).

![The list of your own answers](img/remediation_plus-guidance.webp)

1. **Add guidance.** Write a new answer.
2. **CVE.** The public number of the hole. Click it to see the full answer.
3. **Mitigation.** What to do until the update is installed.
4. **By.** Who wrote it last.
5. **Edit.** Change the answer.

## What it is for

The public advice does not always fit. Perhaps you never install updates in December, or you know a better way to protect the server. Write it here once. Then everybody who looks up this hole in [Remediation intelligence](remediation_plus.md) sees your answer, with your name.

## Write your own answer

![The window to write an answer](img/remediation_plus-guidance-form.webp)

1. **CVE.** The number of the hole, for example *CVE-2024-4577*. You must fill it in.
2. **Product key.** Leave it empty. Then the answer counts for every product.
3. **Recommended patch.** What to install.
4. **Temporary mitigation.** What protects you until then.
5. **Save.** The answer appears in the list and counts at once.

Fill in only the boxes where you know better. For an empty box, people still see the public answer. Scroll down in the window for **Notes**, **Effort** and **Downtime**.

## Check what people see

1. Click the CVE number in the list.
2. Look at the column on the right. Your answers say *tenant guidance* and show a name.

## What the boxes mean

| Box | Meaning |
|---|---|
| **Workaround** | Another way to avoid the danger |
| **Rollback considerations** | How to go back if the repair fails |
| **Verification procedure** | How to check that it worked |
| **Notes** | Everything else, for example whom to call first |
| **Effort** | How much work it is: *low*, *medium* or *high* |
| **Downtime** | Whether something stops: *none*, *brief*, *maintenance_window* or *extended* |

## If something does not look right

| You see | Do this |
|---|---|
| VEYRS does not save a second answer for the same CVE | There is one answer for each CVE and product. Click **Edit** on the first one |
| Your answer does not appear | Check the CVE number. You cannot change it later: write a new answer |
| An answer is old | Click **Edit** and empty the boxes. Then the public answer is back |
