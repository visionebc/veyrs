---
title: Identity directories
purpose: The lists of users that VEYRS reads: where they are and which account it uses to read them.
version: current
status: Verified
---

# Identity directories

> **Where to find it:** Settings › Data intake › Identity directories
>
> **Who can use it:** *SOC Analyst*, *Security Engineer* and *Security Manager* can see the list. **Collect now** needs a *Security Manager*. Adding, changing and deleting needs an *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *Identity exposure* in [Settings › Modules](admin-modules.md).

![The list of directories](img/identity-config.webp)

1. **Add directory.** Connect a new list of users.
2. **Collection.** If the last reading worked. The reason of a failure is under the name.
3. **Collect now.** Read the directory at once.

## What it is for

A **directory** is the central list of users of your company. VEYRS can read three kinds: *Active Directory*, *LDAP* and *Entra ID*. The results appear in [Identity exposure](identity.md).

This page is only for the security check. To let people sign in with their company account, use [Directory](admin-directory.md).

## Add a directory

Ask the administrator of the directory for an account that can only read.

![The window to add a directory](img/identity-config-add.webp)

1. **Kind.** Choose this first. The fields below change with it.
2. **Host.** The name of the server with the directory.
3. **Bind DN (read-only account).** The full name of the account that reads.
4. **Bind password.** Its password. It is stored locked and never shown again.
5. **Collect every (hours, 0 = manual).** 24 means once a day.
6. **Add.** Saves the directory.

Fill in **Name** and **Base DN** too. The *Base DN* says in which part of the directory to look, for example `DC=example,DC=com`.

In **Transport security**, choose **LDAPS** or **StartTLS**. Both protect the password on the way.

Then click **Test** in the line of the directory. If you see *Connection works*, click **Collect now**.

## What the other fields mean

| Field | Meaning |
|---|---|
| **Inactive after (days)** | After this time without a sign-in, an account counts as forgotten |
| **Minimum password length** | Shorter rules in the directory count as a weak point |

> [!WARNING]
> **Delete** removes the directory and everything VEYRS collected from it. Your real directory does not change.

## If something does not look right

| You see | Do this |
|---|---|
| "Could not connect" | Check **Host** and **Port**. Ask the network team if VEYRS can reach the server |
| **Test** says that the password is wrong | Click **Edit** and write the new one. Leave it empty to keep the old one |
| **Collected** is old | Set **Collect every** to 24 |
