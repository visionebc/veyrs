---
title: Organizations
purpose: Separate areas in one installation, for example one for each customer or company of a group.
version: current
status: Verified
---

# Organizations

> **Where to find it:** Settings › Platform › Organizations
>
> **Who can use it:** the administrators of the main organization.

![The list of organizations](img/admin-organizations.webp)

1. **Create organization.** Add a new, empty area.
2. **The name.** Click it to open the organization.
3. **State.** *Open* works normally. *Suspended* is closed. *Main organization* is the one that runs the installation.

## What it is for

Each organization has its own devices, findings and people. Nobody sees the data of another one. Use it if you work for several customers or companies. If you only want to divide the work inside one company, use [Teams](admin-teams.md).

## Create an organization

![The form for a new organization](img/admin-organizations-new.webp)

1. Click **Create organization**.
2. Type the **Name** (1).
3. Check the **Sign-in identifier (slug)** (2). People type it when they sign in.
4. Choose who runs it (3): **Somebody from the main organization** or **A new account, only for this organization**.
5. Choose the **Person** (4), or fill the new account.
6. Tick the **Settings it takes from the main organization** (5). You can change this later.
7. Click **Create organization** (6).

## Look after an organization

![One organization](img/admin-organizations-one.webp)

1. **Suspend.** Close the organization for a time.
2. **Give access.** Let somebody from the main organization work here too.
3. **Edit.** Change the role of this person here. **Remove** beside it takes the access away.
4. **Choose what is shared.** Decide which settings follow the main organization.

> [!WARNING]
> **Suspend** signs everybody out. Sign-ins, keys, agents and planned work stop. Nothing is deleted. **Reactivate** opens the organization again.

## What the words mean

| Word | Meaning |
|---|---|
| **Own accounts** | People who exist only in this organization |
| **People from the main organization** | They use the account they already have, and choose the organization at the top of the page |
| **Its own** | The organization decides this setting itself |
| **Shared settings** | How many settings follow the main organization. They cannot be changed here |

## If something does not look right

| You see | Do this |
|---|---|
| The new organization is empty | This is normal. It starts without devices. Add them with [Asset sources](admin-sources.md) |
| Somebody cannot find the organization | Open it and check **People from the main organization**. Use **Give access** |
| A setting cannot be changed there | It follows the main organization. Click **Choose what is shared** |
| The main organization has no **Suspend** | It runs the installation and cannot be closed |
