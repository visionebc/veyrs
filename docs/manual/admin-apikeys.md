---
title: API keys
purpose: Keys for programs that talk to VEYRS without a person who signs in.
version: current
status: Verified
---

# API keys

> **Where to find it:** Settings › Access › API keys
>
> **Who can use it:** people who may manage keys, for example *Organization Administrator*.

![The list of API keys](img/admin-apikeys.webp)

1. **Create API key.** Make a new key.
2. **Prefix.** The first characters of the key. They help you to recognise it.
3. **Last used.** When a program used the key for the last time.
4. **Expires.** The day when the key stops working.
5. **Revoke.** Stop the key for ever.

## What it is for

A person signs in with a password. A program, for example a script that runs at night, uses an **API key** instead. The key is like a password for one program. Make one key for each program. Then you can stop one without disturbing the others.

> [!WARNING]
> Whoever has the key can use it. Never send it by e-mail and never write it in a document that others can read.

## Create a key

1. Click **Create API key**.
2. Type a **Name** that says which program uses it, for example "Nightly report".
3. Click **Create**. VEYRS shows the key **one time only**.
4. Copy it now and keep it in your password safe.
5. Close the window. Nobody can show the key again, not even an administrator.

A new key works for one year. Write the date in your calendar.

## Stop a key

1. Find the key by its name and **Prefix**.
2. Look at **Last used**. A recent date means that a program still needs it.
3. Click **Revoke**.

> [!WARNING]
> **Revoke** acts at once, without a question, and you cannot undo it. The program stops working with VEYRS until it gets a new key.

## What the columns mean

| Column | Meaning |
|---|---|
| **Name** | The program that uses the key |
| **Prefix** | The start of the key. It is not secret and is not enough to sign in |
| **Last used** | Empty or — means that nobody has used it yet |
| **Expires** | After this day the program needs a new key |

## If something does not look right

| You see | Do this |
|---|---|
| You lost the key | Create a new one, put it in the program and revoke the old one |
| The program says that a permission is missing | The key may not read or change that data. Ask the person who runs VEYRS for a key with that permission |
| Several keys stop on the same day | A key stops when the account of its creator is stopped. Check it in [Users](admin-users.md) |
| A revoked key is still in the list | The list also keeps old keys. A revoked key does not work any more |
| A key was never used | Ask its owner. If nobody needs it, revoke it |
