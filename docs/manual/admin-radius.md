---
title: RADIUS
purpose: Sign-in through a RADIUS server, for example with a confirmation on the phone.
version: current
status: Verified
---

# RADIUS

> **Where to find it:** Settings › Access › RADIUS
>
> **Who can use it:** *Organization Administrator*.

![The RADIUS form with example values](img/admin-radius.webp)

1. **Servers.** The names of your RADIUS servers.
2. **Shared secret.** The password between VEYRS and the RADIUS server. It has at least 16 characters.
3. **Timeout (s).** How many seconds VEYRS waits for an answer.
4. **Role from the reply attribute.** Whether the RADIUS server may decide the role.
5. **Save and turn on.** Keep the values and start to use them.
6. **Test with a test account.** Try a sign-in before your people do it.

## What it is for

**RADIUS** is an old and common way to check passwords. Many companies use it for the network and for codes on the phone. Use this screen only if your company has such a server. If you have a directory or a central sign-in page, use [Directory](admin-directory.md) or [Single sign-on](admin-sso.md).

## Connect the RADIUS server

1. Ask the person who runs the RADIUS server to add VEYRS as a client. You get a shared secret.
2. Check that each person already has an account in [Users](admin-users.md). RADIUS checks the password; it does not create accounts.
3. Fill **Servers** and **Shared secret**.
4. Set **Timeout (s)**. Use 60 if people have to confirm on the phone.
5. Click **Save and turn on**.
6. Go to **Test with a test account**. Type the user name and password of a test person, then click **Run the test**.
7. Ask one colleague to sign in before you tell everybody.

> [!WARNING]
> With wrong values, people cannot sign in through RADIUS. Stay signed in until the test is good, so that you can click **Turn off**.

> [!NOTE]
> The administrators of the whole installation always use their VEYRS password. A broken RADIUS server cannot lock them out.

## What the words mean

| Word | Meaning |
|---|---|
| **Shared secret** | The same text is on both sides. It proves that VEYRS may ask |
| **Reply attribute** | A piece of text that the server sends back with its answer |
| **Timeout (s)** | After these seconds VEYRS stops waiting |

## If something does not look right

| You see | Do this |
|---|---|
| The test ends without an answer | Check the server name. Ask if VEYRS is a client there and if the firewall lets it through |
| The secret is refused | Use at least 16 characters |
| The phone message comes too late | Set **Timeout (s)** to 60 |
| The password is right, but the person cannot enter | The person has no account here. Create it in [Users](admin-users.md) |
