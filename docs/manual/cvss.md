---
title: CVSS Calculator
purpose: A calculator that gives a security hole a number from 0 to 10.
version: current
status: Verified
---

# CVSS Calculator

> **Where to find it:** Intelligence › CVSS Calculator
>
> **Who can use it:** everybody who can read vulnerabilities.

![The calculator with a finished score](img/cvss.webp)

1. **Analyse a bulletin…** Paste a text and let VEYRS choose the answers for you.
2. **The version.** Use the same version as the text you compare with. If you are not sure, take v3.1.
3. **The questions.** Click one answer in each line. The score changes at once.
4. **The score.** From 0 (harmless) to 10 (as bad as possible).
5. **Copy vector.** Copy your answers as one line of text.

## What it is for

**CVSS** is the common way to say how bad a security hole is. Most holes already have a number. Use the calculator when a hole has no number yet. It also helps you understand a number that somebody sent you. Nothing is saved here, so you can try things without danger.

## Calculate a score

1. Open **Intelligence › CVSS Calculator**.
2. Answer the lines under **Base**. The table below helps you.
3. Read the number on the right.
4. Click **Explain** to see how each answer changes the number.
5. Click **Copy vector** and paste it where you need it.

You can leave **Temporal** and **Environmental** on *Not Defined*. They are for details that you often do not know.

## Understand a score you received

A **vector** is a line like `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`. It contains all the answers.

1. Find **Load a vector**, below the score.
2. Paste the line there.
3. Click **Parse & load**. The answers and the score appear.

## Let VEYRS read a bulletin

1. Click **Analyse a bulletin…**.
2. Paste the text in **Bulletin text**.
3. If you do not want to use the AI model, remove the mark in the window.
4. Click **Analyse**. VEYRS proposes the answers and tells you if the problem affects you.
5. Read the proposal. A label says if the answer comes from the text or from the model.
6. Click **Fill the calculator with this**.

## What the questions mean

| Question | In plain words |
|---|---|
| **Attack Vector** | From where can somebody attack? *Network* means from far away |
| **Attack Complexity** | Is it easy or hard? |
| **Privileges Required** | Does the attacker need an account? |
| **User Interaction** | Must a person click or open something? |
| **Scope** | Can the attack reach other systems too? |
| **Confidentiality** | Can the attacker read your data? |
| **Integrity** | Can the attacker change your data? |
| **Availability** | Can the attacker stop the system? |

| Score | Name |
|---|---|
| 9.0 to 10 | Critical |
| 7.0 to 8.9 | High |
| 4.0 to 6.9 | Medium |
| 0.1 to 3.9 | Low |

## If something does not look right

| You see | Do this |
|---|---|
| Your score is not the published one | Compare the version and every answer. One different answer is enough |
| The line you pasted is not accepted | Copy it again from the start to the end, without spaces |
| The risk of a finding is not this number | Correct. The risk also looks at your device. See [Why a finding has its score](intel_plus-finding.md) |
