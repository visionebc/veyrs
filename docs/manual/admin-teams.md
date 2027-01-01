---
title: Teams
purpose: The groups that own devices and receive the work, with the people responsible and their e-mail addresses.
version: current
status: Verified
---

# Teams

> **Where to find it:** Settings › Access › Teams
>
> **Who can use it:** people who can read teams see the list. *Organization Administrator* changes it.

![The list of teams](img/admin-teams.webp)

1. **New team.** Create a team.
2. **Responsibles.** The people who answer for the team.
3. **Email.** The addresses that receive the messages of the team.
4. **Edit.** Change the name, the addresses and the people.

## What it is for

A team owns devices. When VEYRS finds a problem on a device, the work goes to its team. A device without a team has nobody who repairs it. So create your teams early, for example *Server Team* and *Network Team*.

## Create a team

1. Click **New team**.
2. Type the **Name**.
3. Type the e-mail address of the team in **Team emails**. A shared mailbox is a good choice.
4. Click **Create**. The team appears in the list, still without people.

## Add people and a responsible

![The form of a team](img/admin-teams-edit.webp)

1. Click **Edit** in the line of the team.
2. Check **Team emails (one or more)** (1).
3. Type an e-mail or a user name in **Add a person (email or username)** (5) and click **Add**. The person needs an account first: see [Users](admin-users.md).
4. Tick **Responsible** (2) for the person who answers for the team.
5. Fill **Extra emails** (3) if this person also reads another mailbox.
6. To take somebody out, click **✕** (4).
7. Click **Save** (6). Nothing changes before this click.

> [!TIP]
> Do you have many teams already in another system? See [Import teams](admin-teamimport.md).

## What the columns mean

| Column | Meaning |
|---|---|
| **Name** | The name people see everywhere |
| **Slug** | The short name for import files. VEYRS makes it from the name |
| **Responsibles** | People who answer for the team. The team messages also go to their extra addresses |
| **Members** | How many people are in the team |
| **Email** | The mailboxes of the team |

## If something does not look right

| You see | Do this |
|---|---|
| **Responsibles** shows — | Nobody is responsible yet. Click **Edit** and tick **Responsible** for one person |
| A person cannot be added | The person has no account. Create it in [Users](admin-users.md) |
| The people you added are gone | The form was closed without **Save**. Add them again and save |
| The team gets no messages | Check the address in **Email** for typing mistakes |
