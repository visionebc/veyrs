---
title: Import teams
purpose: Create your teams from a list that already exists, in NetBox or in the company directory, and give each device to its team.
version: current
status: Verified
---

# Import teams

> **Where to find it:** Settings › Data intake › Import teams
>
> **Who can use it:** only an administrator.

![The page to import teams from NetBox](img/admin-teamimport.webp)

1. **Source.** Which NetBox to read. It comes from [Asset sources](admin-sources.md).
2. **Preview.** Shows which teams would be created. Nothing is saved.
3. **Import.** Creates the teams.
4. **Dry run.** Shows which devices would get a team. Nothing is saved.
5. **Assign.** Gives the devices to the teams.

## What it is for

Each device should belong to a team, because the team of the device gets its problems. If another system already knows who is responsible for what, you do not have to type it again. Use this page when you start with VEYRS, and again after a reorganization.

> [!NOTE]
> This page never deletes a team and never creates a user. A team that is gone in the other system stays in VEYRS.

## Create the teams from NetBox

1. Choose the NetBox in **Source**.
2. Look at **Teams list**. It says which NetBox list is read; normally it is the list of tenants (the owners of devices).
3. Click **Preview** and read the names.
4. If they are right, click **Import**.

The new teams appear in [Settings › Teams](admin-teams.md). Tick **Also update teams that already exist** only if NetBox is right and VEYRS is wrong.

## Give the devices to the teams

1. Do the import of the teams first.
2. Go to **Assign assets to the teams**.
3. Click **Dry run** and read how many devices change.
4. Click **Assign**.

VEYRS compares the owner that NetBox wrote on each device with the names of the teams.

> [!WARNING]
> With **Overwrite existing assignments** ticked, a team that somebody chose by hand is replaced.

## Use the company directory

The second box, **LDAP / Active Directory**, makes teams from the groups of your company. **LDAP** is the list of people and groups that many companies use to sign in. The box says *not ready* until an administrator fills in [Settings › Directory](admin-directory.md). You can also let VEYRS put people into the teams. It only takes people who already have a user in VEYRS.

## What the words mean

| Word | Meaning |
|---|---|
| **ready** | The other system is connected |
| **not ready** | Connect it first |
| **Team attribute** | The field of the VEYRS team that gets filled |
| **NetBox path** | Where the value comes from in NetBox |

## If something does not look right

| You see | Do this |
|---|---|
| NetBox is **not ready** | Add NetBox in [Asset sources](admin-sources.md) |
| The preview shows no teams | Remove the text in **NetBox filter**; it may be too strict |
| **Dry run** shows 0 devices | Sync NetBox once in [Asset sources](admin-sources.md). The owner is read in that step |
