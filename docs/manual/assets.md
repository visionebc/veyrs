---
title: Inventory
purpose: The list of all your computers, servers and network devices. Everything else in VEYRS starts here.
version: current
status: Verified
---

# Inventory

> **Where to find it:** Estate › Inventory
>
> **Who can use it:** almost everybody can read it. Adding or changing needs a role such as *Security Engineer*, *Security Manager* or *Asset Owner*. **Match to teams** needs an *Organization Administrator*.

![The list of assets](img/assets.webp)

1. **New asset.** Add one device by hand.
2. **Match to teams.** Give many devices to their teams at once.
3. **Filters.** Type a part of the name. The lists next to it filter by type, team and more.
4. **Tick boxes.** Choose several assets to change them together.
5. **Criticality.** How much your company needs this device.
6. **Exposure.** Who can reach this device over the network.

## What it is for

An **asset** is one thing you must protect: a server, a laptop, a firewall, a cloud disk. VEYRS can only find problems on assets it knows. Good information here also puts the most important work first.

Click a line to open the asset. See [One asset](assets-item.md).

> [!TIP]
> The menu has ready lists. **Internet-exposed** shows what the whole world can reach. **No owning team** shows what nobody looks after.

## Add a device

![The window to add an asset](img/assets-new.webp)

1. **Name.** The only field you must fill in.
2. **IP addresses.** The network address of the device. Put a comma between two addresses.
3. **Criticality.** Choose *Critical* only when work stops without it.
4. **Data classification.** How secret its data is.
5. **Exposure.** Choose *Internet* when everybody can reach it.
6. **Create asset.** Saves the asset and opens its page.

Do you have many devices? Do not type them. An administrator connects a list you already have in [Asset sources](admin-sources.md).

## Change many devices at once

1. Tick the boxes of the devices.
2. Click **Edit selected…**.
3. Set only the fields you want to change. The others stay at **Leave unchanged**.
4. Click **Save**. A message says how many assets changed.

## Give devices to their teams

This works when your devices come from an asset source and your [teams](admin-teams.md) exist.

1. Click **Match to teams**.
2. Choose the **Source** and the **Synced field** that names the team, for example the location.
3. Click **Preview**. Nothing changes yet.
4. Check the team next to each value. Choose another one if it is wrong.
5. Click **Apply**. With **Keep applying after every sync** ticked, new devices get their team too.

## What the columns mean

| Column | Meaning |
|---|---|
| **Type** | Server, laptop, firewall, database and so on |
| **Environment** | *Production* is what your company uses every day. The others are for tests, development and emergencies |
| **Criticality** | Critical, High, Medium or Low: the damage if it stops |
| **Exposure** | *Internet*: everybody. *Partner*: some other companies. *Internal*: only your network. *Isolated*: nobody from outside |
| **Classification** | How secret the data is, from *Public* to *Restricted* |
| **Team** | Who gets the work for this device |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Click **New asset**, or ask an administrator to connect an asset source |
| A device is missing | Clear the filters. Look also in **All assets** in the menu |
| **unowned** in the column Team | Tick the asset, click **Edit selected…** and choose a team |
| **Match to teams** says that no asset source has synced | Give the team by hand with **Edit selected…** |
