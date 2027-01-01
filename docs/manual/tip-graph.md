---
title: Threat graph
purpose: A drawing of an attacker, its programs and its addresses. You see at once what belongs together.
version: current
status: Verified
---

# Threat graph

> **Where to find it:** open an indicator or an object in Security operations › Threat intelligence, then click Graph
>
> **Who can use it:** everybody who can read the threat intelligence, for example *Security Manager* or *SOC Analyst*.
>
> **If you do not see it:** an administrator turns on *Threat intelligence platform* in [Settings › Modules](admin-modules.md).

![The drawing of one campaign](img/tip-graph.webp)

1. **A box.** One object or one indicator. Click it to open its page.
2. **The word on the line.** How the two are connected.
3. **The colours.** Each colour is one type. The list explains them.

## What it is for

A long list does not show how things belong together. A drawing does. Use it to explain an attack to a colleague, or to find the next thing to check. The drawing goes two steps from the place where you started.

## Follow an attack in the drawing

1. Open an [indicator](tip.md) or an [object](tip-objects.md).
2. Click **Graph**.
3. Find the place where you started. Follow the lines from there.
4. Read the word on each line, for example *uses*.
5. Click a box to open its page.
6. Click **Graph** there to continue two steps further.

The same connections are in the list below the drawing. Use the list when the words on the lines are hard to read.

> [!TIP]
> Look for a box with many lines. It is often the program or the server that holds the attack together.

## If something does not look right

| You see | Do this |
|---|---|
| **Nothing to draw** | You opened the page without a start. Open an indicator or an object and click **Graph** |
| Only one box | It has no connections yet. Add one on [its page](tip-object.md) |
| **The graph was cut at 150 objects.** | There are too many. Start from a smaller thing, for example one address |
