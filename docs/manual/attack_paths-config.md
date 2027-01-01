---
title: Attack path rules
purpose: Tell VEYRS how your network is divided and which systems are the most important, so that the map is true.
version: current
status: Verified
---

# Attack path rules

> **Where to find it:** Settings › Exposure management › Attack path rules
>
> **Who can use it:** everybody who can read attack paths. A *Security Manager* can also add relationships. The rest needs an *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *Attack paths* in [Settings › Modules](admin-modules.md).

![The parts of the network and the open doors between them](img/attack_paths-config.webp)

1. **Add zone.** Describe one part of your network.
2. **Networks.** The addresses that belong to this part.
3. **Allow a flow.** Say which part can talk to which other part.
4. **Add relationship.** Say that one device or person has power over another.

## What it is for

The [map of attack paths](attack_paths.md) is only as good as these rules. Ask the person who runs your network to fill in this page with you. You need the list of networks and the rules of your firewall.

A **zone** is a part of the network, like a room in a building. A **flow** is a door between two rooms.

## Describe your network

1. Click **Add zone**. Write a **Name** and choose the **Kind**.
2. Write its **Networks**, for example `203.0.113.0/24`. Save it.
3. Do the same for each part of the network.
4. Click **Allow a flow**. Choose **From zone** and **To zone**.
5. Write the **Ports**. Leave it empty if everything is allowed.
6. Open [Attack paths](attack_paths.md) and click **Recompute now**. Only then the map changes.

A **port** is the number of a door on a computer. Websites use 443.

## Choose the most important systems

![The rules for the most important systems](img/attack_paths-config-crown.webp)

1. **Asset criticality.** Devices with these levels count as crown jewels.
2. **Tags.** Devices with one of these labels count too.
3. **Maximum hops.** The most steps a way can have. A small number gives a simpler map.
4. **Assume breach in.** Tick a zone to ask: *what if the attacker is already there?*

Click **Save rules** when you finish.

## What the kinds of zone mean

| Kind | Meaning |
|---|---|
| **Internet** | Everything outside your company |
| **DMZ** | Servers that people outside can open |
| **Internal** | Offices and normal servers |
| **Restricted** | Systems with secret data |
| **Management** | Where administrators work |
| **Cloud** | Systems at a cloud company |
| **OT** | Machines in a factory or a building |

## If something does not look right

| You see | Do this |
|---|---|
| The map did not change | Click **Recompute now** on the map |
| Everything can reach everything | Add zones. Devices without a zone count as one open network. You can switch that off with **Treat unzoned assets as one flat network** |
| **Allow a flow** asks for zones | Add at least two zones first |
| A wrong line | Click **Delete** in that line |
