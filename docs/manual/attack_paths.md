---
title: Attack paths
purpose: A map of the ways an attacker could go, step by step, from the Internet to your most important systems.
version: current
status: Verified
---

# Attack paths

> **Where to find it:** Exposure management › Attack paths
>
> **Who can use it:** *Security Manager*, *Security Engineer*, *SOC Analyst* and *Executive / CISO* can read it. **Recompute now** needs a *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Attack paths* in [Settings › Modules](admin-modules.md).

![The map of possible ways into the company](img/attack_paths.webp)

1. **Recompute now.** Draws the map again with the newest information. VEYRS also does it every hour.
2. **The numbers.** How many ways there are, where they start and how many important systems they reach.
3. **Graph.** The map. It starts at the Internet on the left. A red ring marks an important system.
4. **Reset view.** Shows the whole map again after you moved it. **+** and **−** make it bigger or smaller.

## What it is for

One small hole can be the first step to a big system. This screen shows such chains. It helps you choose the one repair that closes many ways at once.

> [!NOTE]
> These are **possible** ways. The screen does not say that somebody is inside. It uses what VEYRS knows about your devices, your network and their holes.

A **crown jewel** is a system you cannot lose, for example the customer database. An **entry point** is a device where an attacker can start.

## Close the most dangerous way

![The list of the most dangerous ways](img/attack_paths-list.webp)

1. **Target.** The important system at the end.
2. **Route.** The steps from the Internet to it.
3. **Score.** From 0 to 100. A high number means more damage and an easier way.
4. **Confidence.** How sure VEYRS is about the way.

Do this:

1. Click the first line. The way lights up on the map.
2. Click a point or a line of the map. The box on the right shows the reason for it.
3. Look at **Single points of compromise**. A device in many ways is the best place to start.
4. Open that device in the [Inventory](assets.md) and repair its problems.
5. Click **Recompute now** and check that the way is gone.

## What the words mean

| Word | Meaning |
|---|---|
| **Confirmed** | It was measured |
| **Observed** | A data source or a person wrote it down |
| **Inferred** | VEYRS concluded it from a rule |
| **Lateral movement paths** | Ways that jump from one device to another |
| **Privilege escalation paths** | Ways where the attacker gets the rights of an administrator |
| **Weak segmentation** | Open doors between two parts of your network, used by many ways |
| **Excessive permissions** | Accounts with too many rights |

## If something does not look right

| You see | Do this |
|---|---|
| No ways at all | Good news, or missing information. Check **Exposure** in the [Inventory](assets.md) |
| A way that cannot exist | Correct the zones in [Attack path rules](attack_paths-config.md) |
| An important system is missing | Set its **Criticality** to *Critical*, then recompute |
| Too many lines on the map | Choose *Observed* in **Minimum confidence** |
