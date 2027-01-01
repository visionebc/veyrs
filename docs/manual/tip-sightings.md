---
title: Sightings
purpose: The list of moments when something from an attacker appeared in your company.
version: current
status: Verified
---

# Sightings

> **Where to find it:** Security operations › Threat intelligence › Sightings
>
> **Who can use it:** everybody who can read the threat intelligence, for example *Security Manager* or *SOC Analyst*.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![The list of sightings](img/tip-sightings.webp)

1. **Origin.** Show only what VEYRS found, or only what people wrote down.
2. **Search sightings.** Find an address, a name or a computer. Then click **Apply**.
3. **Where.** The computer, the address or the source where it was seen.
4. **Origin.** *Events* means found by VEYRS in the records. *Manual* means written by a person.
5. **Count.** How often it was seen there.
6. **Last seen.** The last time.

## What it is for

A **sighting** means that a known bad address, name or file was here. This is more serious than a line in a list from outside. Open this page each morning, and check the newest lines first.

## Check a sighting

1. Look at **Last seen**. Start with the newest.
2. Look at **Where**. It tells you which computer or address to check.
3. Click the indicator. Its [page](tip-indicator.md) says how sure the information is and who is behind it.
4. Search the same value in [Quick pivot](hunting-pivot.md). You see what happened before and after.
5. If it is real, open a [case](cases.md), so that somebody works on it.

> [!NOTE]
> Not every sighting is an attack. An address can change its owner. Always check how old the information is.

To write down a sighting yourself, open the indicator and click **Record sighting**.

## What to do first

| You see | What it can mean |
|---|---|
| One computer, a high count | This computer talks to the attacker again and again. Check it now |
| Many computers, one address | A mail or a website reached many people |
| A sighting with an alert | VEYRS was sure enough to call somebody. Look in [Detection](detection.md) |
| A low count, some weeks ago | Probably over. Read the indicator before you close it |

## If something does not look right

| You see | Do this |
|---|---|
| **No sightings** | Nothing was found, or no records arrive. Check [Event sources](event-sources.md) |
| Your own server appears | The indicator is wrong for you. Open it and click **Revoke** |
| Old lines are gone | An administrator decides how long they stay, in [Threat intelligence settings](tip-settings.md) |
