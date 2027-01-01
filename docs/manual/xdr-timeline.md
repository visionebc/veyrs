---
title: Entity timeline
purpose: Everything that one person, computer or address did, in the order it happened.
version: current
status: Verified
---

# Entity timeline

> **Where to find it:** Security operations › Entity timeline
>
> **Who can use it:** everybody who can read XDR, such as *SOC Analyst*. You only read here.
>
> **If you do not see it:** an administrator turns on *XDR* in [Settings › Modules](admin-modules.md).

![Choose whom you want to see](img/xdr-timeline-search.webp)

1. **Entity type.** User, host (a computer) or IP address.
2. **Value.** The name or the address.
3. **Show timeline.** Opens the page.

## What it is for

Use this screen when you have a name and want to know the story. It puts sign-ins, programs and network traffic of one person in one list. You do not need to write a search.

## See what a person did

1. Open **Security operations › Entity timeline**.
2. Choose **User** in **Entity type**.
3. Write the sign-in name in **Value**, for example `charlie.weber`.
4. Click **Show timeline**.
5. Choose the time at the top right. 72 h is three days.

![The timeline of one user](img/xdr-timeline.webp)

1. **24 h.** The time that you look at, up to 336 h, which is 14 days.
2. **The dots.** Each dot is one thing that happened. Each line is one area.
3. **Chains.** Attack chains with this person. Click one to open it.
4. **Detections.** Suspicious patterns with this person.
5. **Timeline.** Everything as a list, with the oldest first.

## What the columns mean

| Column | Meaning |
|---|---|
| **When** | The time |
| **Security domain** | The area: sign-ins, computer, network or cloud |
| **From** | *Signal* is something that VEYRS finds suspicious. *Event* is a normal line of a system |
| **Severity** | How serious it is |
| **Summary** | What happened |

## If something does not look right

| You see | Do this |
|---|---|
| The timeline is empty | Check the spelling. Then choose a longer time |
| You know the person, but not the sign-in name | Look for the name in [Event search](events.md) |
| The person was on holiday, but there are sign-ins | Somebody else may use the account. Open a [case](cases.md) now |
