---
title: Timeline of a CVE
purpose: The story of one security hole in dates, from the first day until today.
version: current
status: Verified
---

# Timeline of a CVE

> **Where to find it:** open [One CVE](intel-item.md) and click **Full timeline**, or click a CVE in Intelligence › Intelligence changes
>
> **Who can use it:** everybody who can read vulnerabilities.

![The dates of one CVE](img/intel_plus-cve.webp)

1. **Warnings.** The short facts: is it used by criminals, is there a ready attack program.
2. **The important dates.** Each box has one moment and the source that reported it.
3. **Timeline.** The same dates in order. The text between two points is the time that passed.
4. **Events.** Every single record, with its source and a link.
5. **CVE detail.** Go to the page with the description and your devices.

## What it is for

Use this page to explain *why* something is urgent. For example: "The attack was public one day after the hole, and we still have it." It is useful for a report, for a meeting, or after an incident.

## Decide if a hole is urgent

1. Look at the warnings at the top. *Exploited in the wild* means real attacks happen.
2. Look at **First public exploit**. If there is a date, an attack is easy.
3. Look at **Patch available**. If there is a date, you can install the fix.
4. Click **CVE detail** to see which of your devices have the hole.

> [!NOTE]
> VEYRS shows only links and names of attack programs. It never stores or runs them.

## What the words mean

| Word | Meaning |
|---|---|
| **CISA KEV** | The hole is on the public list of holes in use |
| **Exploited in the wild** | Real attacks were reported |
| **Weaponized** | A ready tool exists. Attackers need little knowledge |
| **Public exploit** | A way to attack is public |
| **EPSS** | The chance of an attack in the next 30 days |
| **Milestone** | One of the important dates at the top |
| **Not reported** | No source gave a date. It does not mean that it did not happen |

## If something does not look right

| You see | Do this |
|---|---|
| Many boxes say "Not reported" | A source may be off or old. Look at [Sources health](intel_plus.md) |
| The points look equally far apart | Correct. Read the time written between them |
| Two dates for the same thing | Two sources reported it. The first one counts |
| No **Patch available**, but the maker has a fix | Add the notice in [Vendor advisories](advisories.md) |
