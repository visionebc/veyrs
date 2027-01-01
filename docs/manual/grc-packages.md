---
title: Audit packages
purpose: Ready files for an auditor, with the answers, the proofs and the problems of a check.
version: current
status: Verified
---

# Audit packages

> **Where to find it:** Governance › Audit packages
>
> **Who can use it:** roles that can read governance, for example *Compliance Officer*, *Security Manager* or *Auditor*.
>
> **If you do not see it:** an administrator turns on *GRC* in [Settings › Modules](admin-modules.md).

![The list of packages](img/grc-packages.webp)

1. **Created.** When somebody made the package, and who.
2. **Files.** How many files are inside.
3. **sha256.** The fingerprint of the package. It changes if somebody changes the content.
4. **Download.** Save it on your computer.

## What it is for

An auditor wants everything together: each rule, your answer, the proof and the open problems. A package is one compressed file with all of that. You give it to the auditor, and they do not need an account in VEYRS.

## Make a package

1. Open **Governance › Assessments** and click a check.
2. Click **Build audit package**. VEYRS makes the file and your browser saves it.
3. The package also stays in this list, so you can download it again.

A package shows the moment when you made it. If you change something later, make a new one. See [One assessment](grc-assessments-item.md).

## Give it to the auditor

1. Click **Download** in the line of the package.
2. Look inside before you send it.
3. Send it in a safe way, for example with an encrypted message.
4. Tell the auditor the text under **sha256** by another way, for example by telephone. With it, the auditor can check that nobody changed the file.

> [!WARNING]
> A package has the names of your devices and their open problems. Give it only to people who may know this.

## What the columns mean

| Column | Meaning |
|---|---|
| **Created** | Date and time |
| **Prepared by** | Who made it |
| **Files** | The number of files inside |
| **Size** | How big it is |
| **sha256** | The fingerprint. It is also in the [Audit log](audit.md) |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Nobody made a package yet. Start in [Assessments](grc-assessments.md) |
| An old package is missing | VEYRS keeps the newest 50. Keep important ones in your own archive |
| An answer in the package is old | Correct it in the assessment and make a new package. A closed check cannot be changed |
