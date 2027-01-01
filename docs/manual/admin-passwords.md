---
title: Password policy
purpose: The rules for passwords and for the second proof at sign-in.
version: current
status: Verified
---

# Password policy

> **Where to find it:** Settings › Access › Password policy
>
> **Who can use it:** *Organization Administrator*.

![Two-factor sign-in and the rules of today](img/admin-passwords.webp)

1. **Require two-factor sign-in.** Everybody needs a second proof from now on.
2. **Authenticator app.** One of the ways to give the second proof. The others are a code by e-mail or by Telegram.
3. **Save methods.** Keep your choice of ways.
4. **What people are asked for today.** The rules in short, and how many accounts they reach.

## What it is for

A stolen password is the easiest way into a system. **Two-factor** sign-in (also called MFA) asks for a second proof, for example a code on the phone. A thief with only the password then stays outside. These rules apply to passwords that VEYRS keeps. People from a directory follow the rules of that directory.

## Require the second proof for everybody

1. Tell your people first. They need a phone with an authenticator app.
2. Check that the ways you want are ticked, then click **Save methods**.
3. Click **Require two-factor sign-in**.

> [!WARNING]
> The button acts at once, without a question. People without a second proof have to set it up at their next sign-in. Nobody is locked out.

## Change the password rules

![The rules for passwords](img/admin-passwords-rules.webp)

1. Set **Minimum length** (1). Long passwords protect best. VEYRS does not accept fewer than 12 characters.
2. Keep **Refuse passwords that contain the person's name, user name or e-mail address** (2) ticked.
3. Set **Previous passwords that may not be reused** (3). 0 means no check.
4. Set **Maximum age (days)** (4). 0 means that passwords do not expire.
5. Decide if people may reset a forgotten password with a code by e-mail (5).
6. Click **Save the policy** (6).

Old passwords stay valid. VEYRS checks the new rules when somebody chooses the next password.

## What the settings mean

| Setting | Meaning |
|---|---|
| **Optional** / **Required** | Whether everybody needs the second proof |
| **Maximum age (days)** | After these days the person has to choose a new password. The count starts on the day you switch it on |
| **Warn this many days before** | From then on the person sees a warning. The number must be smaller than the maximum age |
| **Forgotten passwords** | The code has eight digits, works once and for 15 minutes |

## If something does not look right

| You see | Do this |
|---|---|
| **E-mail code** is grey | VEYRS cannot send e-mail yet. Ask the person who runs the server |
| The last way cannot be switched off | At least one way must stay. Tick another one first |
| Only one person needs the second proof | Do not require it for everybody. Use **Edit** in [Users](admin-users.md) |
| Somebody lost the phone | The person signs in with a recovery code. Without one, the person who runs the server removes the second proof. See [Sign in](signin.md) |
