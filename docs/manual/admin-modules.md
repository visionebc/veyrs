---
title: Modules
purpose: The parts of VEYRS that you can turn on and off, so that people see only what your company uses.
version: current
status: Verified
---

# Modules

> **Where to find it:** Settings › Platform › Modules
>
> **Who can use it:** only an administrator of the whole installation.

![Some modules with their switches](img/admin-modules.webp)

1. **The box.** The switch of the module. The word next to the name says if it works.
2. **Needs.** This module works only if the other one is on too.
3. **When off.** What stops if you turn it off.
4. **Needed by.** The modules that stop working without this one.
5. **Its jobs.** The work the module does alone in the background, and when it last ran.

## What it is for

VEYRS has many parts, and few companies need all of them. A **module** is one such part, for example cases or cloud security. A module that is off is not in the menu and uses no computer power. Many modules are off in a new installation. If a page of this manual says "if you do not see it", you turn it on here.

## Turn a module on

1. Open **Settings › Platform › Modules**.
2. Find the module. The modules are in groups.
3. Read **Needs**. If it names another module, turn that one on first.
4. Tick the box.
5. VEYRS asks to load the page again. Click **Reload now**. The new pages are in the menu.

## Turn a module off

1. Read **Needed by**. Those modules stop working too.
2. Take the tick away.
3. Read the question and click **Turn off**.

> [!WARNING]
> The pages disappear for **everybody** in this installation. Tell people first. The data is not deleted: turn the module on again and all is there.

A change reaches all servers of VEYRS in about 30 seconds.

## What the states mean

| State | Meaning |
|---|---|
| **On** | The module works |
| **Waiting** | You turned it on, but a module it needs is off |
| **Off** | The module does nothing. Its data is kept |
| **Built-in** | It comes with the basic VEYRS. You can still turn it off |

## If something does not look right

| You see | Do this |
|---|---|
| A module is on, but its pages are not in the menu | Load the page again in your browser. If they are still not there, your role may not allow them: see [Settings › Roles](admin-roles.md) |
| **Waiting** | Turn on the module named in **Needs** |
| A job of a module shows an error | Look at [Module jobs](admin-jobs.md) |
| You do not see this page | You are not an administrator of the whole installation |
