---
title: One indicator
purpose: Everything about one address, name or file of an attacker. Where the information comes from, who uses it and where it was seen.
version: current
status: Verified
---

# One indicator

> **Where to find it:** Security operations › Threat intelligence › Indicators, then click a value
>
> **Who can use it:** *Security Manager* can read. *SOC Analyst* and *Detection Engineer* can change. Only an *Organization Administrator* can delete.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![One indicator with its sources and sightings](img/tip-indicator.webp)

1. **Graph.** A drawing of everything that is connected with it.
2. **Record sighting.** Write down that you saw it somewhere.
3. **Revoke.** Say that it is wrong or no longer dangerous.
4. **Sources.** Who told VEYRS about it. **Entered by hand** means a person.
5. **Relationships.** The attackers, campaigns and bad programs that use it.
6. **Sightings.** Where it was seen in your company, and how often.

## What it is for

You received an alarm about an address. This page tells you how sure the information is, and who stands behind it. Then you decide: act now, watch, or say that it is wrong.

## Decide if it is serious

1. Look at **Confidence**. The first number is how sure it is today. It falls when the information gets old.
2. Read **Sources**. Two independent sources are better than one.
3. Read **Relationships**. The name of a known attacker makes it more serious.
4. Read **Sightings**. A sighting on one of your computers means that you must check this computer.

To search the value in all records, use [Quick pivot](hunting-pivot.md).

## Write down that you saw it

1. Click **Record sighting**.
2. Choose where in **Seen on**: a host, an IP address, a source or something else.
3. Write the name of the computer or the address in **Where**.
4. Write how often in **Count**, and a short **Note**.
5. Click **Record**. The sighting appears in the list. If the indicator is sure enough, VEYRS also makes an alert.

## Say that it is wrong

1. Click **Revoke**.
2. Confirm. The state changes to **Revoked**, and VEYRS does not look for it any more.

> [!WARNING]
> **Delete** removes the indicator with its relationships and its sightings. You cannot get them back. Use **Revoke**, so that others see it was wrong.

## If something does not look right

| You see | Do this |
|---|---|
| **Low confidence** | The information is old. Click **Edit** and set a higher confidence if it is still true |
| No sightings | VEYRS did not find it in your records. This is good news |
| No relationships | Nobody has connected it. Open an [object](tip-objects.md) and add the connection there |
