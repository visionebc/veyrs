---
title: One cloud analysis
purpose: The result of one check of a cluster or a Docker computer, with advice for each mistake.
version: current
status: Verified
---

# One cloud analysis

> **Where to find it:** Exposure management › Cloud security › Analyses, then click an analysis
>
> **Who can use it:** *Security Engineer* and *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Cloud security* in [Settings › Modules](admin-modules.md).

![The result of the check of a cluster](img/cloud-analysis.webp)

1. **The four numbers.** How many mistakes there are of each severity.
2. **Rule.** Shows only one kind of mistake.
3. **Object.** The exact thing with the wrong setting.
4. **Recommendation.** What to change.
5. **All analyses.** Goes back to the list.

## What it is for

Give this page to the people who run the cluster. Each line says what is wrong, where, and how to repair it. They make the change in their own system. VEYRS only reads.

## Repair the worst mistakes

1. Start with the lines marked **Critical**.
2. Read **Detection**. The small text says why it is dangerous.
3. Copy the name in **Object** and give it to your cloud team with the **Recommendation**.
4. After the repair, make a new analysis with a new file.
5. Compare the numbers at the top.

## What the mistakes mean

| Kind | In simple words |
|---|---|
| **cluster-admin granted** | A person or a program can do everything in the cluster |
| **mounts host path** | A small program can read the disk of the whole computer |
| **privileged container** | A small program has all the rights of the computer |
| **Secrets readable** | A program can read all passwords of the cluster |

**Subjects** shows which people or programs have the right. **Objects read** at the end shows how much the analysis covered.

## If something does not look right

| You see | Do this |
|---|---|
| "No asset was linked" | The mistakes are only here, not in the work list. Do the analysis again and choose an asset |
| Few or no lines | Look at **Objects read**. The file may be incomplete |
| A mistake that you need on purpose | Talk to your security team. Write down why |
