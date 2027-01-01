---
title: Secret storage
purpose: Shows where VEYRS keeps the passwords and keys of your other systems.
version: current
status: Verified
---

# Secret storage

> **Where to find it:** Settings › Platform › Secret storage
>
> **Who can use it:** *Organization Administrator*. You only read here; there is nothing to click.

![Where the passwords and keys are kept](img/admin-secrets.webp)

1. **Stored credentials.** The way that is in use now.
2. **Still on this host.** How many passwords and keys somebody could read with full access to this server.
3. **Next step.** What the person who runs the server can do next.
4. **This organization's credentials, by where they are stored.** How many there are of each kind, and where.

## What it is for

VEYRS signs in to other systems, for example to a scanner. For this it needs their passwords and keys. They are always encrypted, that means unreadable without a second key. This screen shows where that second key is. Auditors often ask this question.

## Answer an auditor

1. Read the title beside **Stored credentials**. It names the way.
2. Read the number in **Still on this host**.
3. Look at the last line, **Totals**. It adds up the whole table.
4. Must the keys leave this server? Then show **Next step** to the person who runs it.

## What the ways mean

| Way | Meaning |
|---|---|
| **local** | Everything is on this server, encrypted. The key is on the same server |
| **mirror** | A copy is also in the vault. This is a step on the way there |
| **vault** | The passwords and keys are only in the vault |
| **Empty** | There is a place for a password, but nobody filled it |
| **Unrecognised** | VEYRS cannot say where this one is. Ask the person who runs the server |

A **vault** is a separate program that only keeps secrets and writes down who read them.

> [!NOTE]
> The way is changed on the server, not in the console. Plan it with the person who runs the server.

## If something does not look right

| You see | Do this |
|---|---|
| **local**, and your rules ask for a vault | Give the text of **Next step** to the person who runs the server |
| **Vault not usable** | Connected systems may stop working. Tell the person who runs the vault now |
| A number in **Unrecognised** | VEYRS cannot read where it is. Show the line to the person who runs the server |
