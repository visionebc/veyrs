---
title: Directory
purpose: Lets people sign in with the user name and password they already use at work.
version: current
status: Verified
---

# Directory

> **Where to find it:** Settings › Access › Directory
>
> **Who can use it:** *Organization Administrator*.

![The connection to the directory](img/admin-directory.webp)

1. **Host.** The name of your directory server.
2. **LDAPS.** The protected connection. Use this or **StartTLS**, never both.
3. **Bind DN.** The account that VEYRS uses to look people up.
4. **Bind password.** The password of that account.
5. **Base DN.** The place in the directory where the search starts.

## What it is for

A **directory** is the central list of people in a company, for example Active Directory. **LDAP** is the language to ask it. With this connection your people need no new password. When somebody leaves and the directory account is closed, the way into VEYRS is closed too.

> [!TIP]
> Do this together with the person who runs your directory. They know the values for all the fields.

## Connect the directory

1. Ask for an account that may only read the directory.
2. Fill **Host**, **Bind DN**, **Bind password** and **Base DN**.
3. Keep **LDAPS** and **Verify certificate** ticked.
4. Click **Save**. This keeps the values and does not turn the sign-in on.

## Give the roles, test and turn it on

![Groups, new accounts and the buttons](img/admin-directory-groups.webp)

1. In **Group → role mapping** (1), write which group gets which role. A group that is not here gives no rights.
2. Tick **Re-apply group roles on every sign-in** (2) if the directory decides the roles.
3. Leave **Create accounts on first sign-in** (3) off, unless every person found may get an account.
4. Click **Save** (4).
5. Click **Test connection** (5), then **Run test**. You can also look up one person.
6. When the test is good, click **Turn it on and save** (6).

> [!WARNING]
> If you turn the directory off later, people without a password in VEYRS cannot sign in. Keep one administrator with a password in VEYRS.

## What the words mean

| Word | Meaning |
|---|---|
| **LDAPS** | The connection is protected from the start |
| **StartTLS** | The connection starts open and becomes protected |
| **DN** | The full address of an entry in the directory |
| **Local only** | The directory is off. VEYRS checks all passwords itself |

## If something does not look right

| You see | Do this |
|---|---|
| The test fails on the certificate | Import the certificate authority of your company in [Trust store](admin-truststore.md) |
| The test does not know your last change | The test uses the saved values. Click **Save**, then test again |
| A person signs in but can do nothing | The group has no role. Add it to **Group → role mapping** |
| The old VEYRS password still works | VEYRS checks its own password first. This is normal |
