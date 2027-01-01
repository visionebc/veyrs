---
title: Threat indicators
purpose: The list of addresses, names and files that belong to attackers. VEYRS compares it with the records of your company.
version: current
status: Verified
---

# Threat indicators

> **Where to find it:** Security operations › Threat intelligence › Indicators
>
> **Who can use it:** *Security Manager* can read. *SOC Analyst* and *Detection Engineer* can add and change. Only an *Organization Administrator* can delete.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![The list of threat indicators](img/tip.webp)

1. **Add indicator.** Write one down by hand.
2. **Import STIX bundle.** Load a file that a partner sent you. **STIX** is the common file format for this kind of information.
3. **Look up values.** Paste some addresses or names and see which ones are known.
4. **The numbers.** Active indicators, sightings of the last 7 days, objects and feeds that fail.
5. **The filters.** Type, state, confidence and words. Click **Apply** after a change.
6. **State.** Only **Active** indicators are compared with your records.

## What it is for

An **indicator** is a trace of an attacker: an IP address, a website name, or the fingerprint of a bad file. If one of them appears in your records, somebody must look. Open this page to check if a value is known, or to add one that you heard about.

> [!TIP]
> Most indicators arrive by themselves from [feeds](tip-feeds.md). You only add the special ones.

## Check a list of values

1. Click **Look up values**.
2. Paste the values, one on each line.
3. Click **Look up**.
4. Read the result. **Known threat** means that an active indicator matches. **No active indicator** means that none matches.

## Add an indicator

![The form for a new indicator](img/tip-add.webp)

1. **Type.** What it is, for example *ip* or *domain*.
2. **Confidence.** How sure you are, from 0 to 100.
3. **TLP.** With whom you may share it. See the table below.
4. **Valid until.** The day when it stops to count. Leave it empty to use the normal time for its type.
5. **Value.** The address, the name or the fingerprint.
6. **Add.** VEYRS begins to look for it in new records.

## Load a file from a partner

1. Click **Import STIX bundle** and choose the file.
2. Read the preview. Nothing is written yet.
3. Look at **Skipped items**. They tell you what cannot be used.
4. Click **Import**.

**Export STIX** makes such a file for somebody else. Choose the **Highest TLP to share** with care.

## What the words mean

| You see | Meaning |
|---|---|
| **Active** | Valid, and sure enough. VEYRS looks for it |
| **Expired** | Its last day has passed |
| **Revoked** | Somebody said that it is wrong |
| **Low confidence** | Not sure enough any more. Confidence falls with time |
| **clear**, **green** | You may share it with everybody, or with your community |
| **amber**, **amber+strict** | Only your company and its clients, or only your company |
| **red** | Only the people who received it |

## If something does not look right

| You see | Do this |
|---|---|
| A value is not in the list | The list opens with **Active** only. Choose **Any state** and click **Apply** |
| **Known threat** for one of your own addresses | Open it and click **Revoke** |
| The number of failing feeds is not 0 | Open [Feeds](tip-feeds.md) and read **Last result** |
