---
title: Installed software
purpose: The programs that VEYRS itself uses on its server, with their versions.
version: current
status: Verified
---

# Installed software

> **Where to find it:** Settings › Platform › Installed software
>
> **Who can use it:** the administrators of the main organization. You only read here.

![The programs of one server](img/admin-software.webp)

1. **Node.** The server that answered. A **node** is one server that runs VEYRS.
2. **Re-read now.** Read the versions again.
3. **Running.** The version that works at this moment.
4. **State.** Whether VEYRS found the program.

## What it is for

VEYRS is made of several programs, for example a database. This screen lists them. You need it in two moments: before an update, and when somebody asks "do we have version X?". It does not show the software of your devices. For that, see [Inventory](assets.md).

## Check a version

1. Click **Re-read now**.
2. Find the program in **Platform components**.
3. Read **Running**.
4. Go down to **Python packages** for the small building blocks. *Python* is the language VEYRS is written in.
5. Look at the mark at the top right. **Matches the lock** means that everything is as delivered.

> [!NOTE]
> With two servers you see only the one that answered. Check its name in **Node**.

## What the words mean

| Word | Meaning |
|---|---|
| **found** | The program is there and VEYRS read its version |
| **no version** | The program is there but does not tell its version |
| **not installed** | The program is not on this server. Often it is not needed |
| **unreachable** | VEYRS could not ask the program |
| **drifted** | A building block has another version than the one delivered with VEYRS |
| **Package** | The version in the list of the operating system. Security messages name this one |

## If something does not look right

| You see | Do this |
|---|---|
| **not installed** | Read **Used by**. If you do not use that function, there is nothing to do |
| **unreachable** at the database | Open [Diagnostics](admin-diagnostics.md) and tell the person who runs the server |
| Some packages are **drifted** | Somebody changed them by hand. The next [Software update](admin-updates.md) puts the right ones back |
| An old version after an update | Click **Re-read now** and check the name in **Node** |
