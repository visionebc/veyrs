---
title: Users
purpose: The people who can sign in: who they are, what they may do and which teams' data they see.
version: current
status: Verified
---

# Users

> **Where to find it:** Settings › Access › Users
>
> **Who can use it:** *Organization Administrator* changes everything here. *Security Manager* can only read the list.

![The list of users](img/admin-users.webp)

1. **Add user.** Create an account for a person.
2. **Source.** Where the password is checked. *Local* means VEYRS keeps it. *Directory* means your company directory checks it.
3. **MFA.** Whether the person needs a second proof at sign-in, for example a code from the phone.
4. **Password.** Whether the password expires or must be changed.
5. **Scope…** Choose which teams' data this person sees.
6. **Edit.** Change the name, the role or the password, or stop the account.

## What it is for

Everybody needs an account to sign in. The account has one or more **roles**, and the role says what the person may do. Give each person an own account. Then the [Audit log](audit.md) shows who did what.

## Add a person

![The form for a new user](img/admin-users-add.webp)

1. Click **Add user**.
2. Type the **Email** (1). The person signs in with it.
3. Type a first **Password** (2). It must follow the [Password policy](admin-passwords.md).
4. Tick **Ask for a new password at the first sign-in** (3). Then only the person knows the final password.
5. Tick **Require two-factor sign-in for this account** (4) if this person must use a second proof.
6. Choose the **Role** (5). The page [Roles](admin-roles.md) explains each one.
7. Click **Create user** (6). The account works at once.

> [!NOTE]
> VEYRS does not send the password to the person. Give it to them yourself, in a safe way.

## Show a person only the data of some teams

1. Click **Scope…** in the line of the person.
2. Tick the teams.
3. Click **Apply**.

With teams ticked, devices that have no team disappear too.

> [!WARNING]
> The window always opens with no team ticked, and no team means that the person sees everything. Tick **all** the teams the person needs each time.

## Give somebody a new password

1. Click **Edit** in the line of the person.
2. Go down to **Set a new password** and type it.
3. Keep **Ask for a new password at the next sign-in** ticked.
4. Click **Save**. The person is signed out everywhere and uses the new password.

## Stop an account when somebody leaves

1. Click **Edit** in the line of the person.
2. Remove the tick from **Active — may sign in**.
3. Click **Save**. The person is signed out. Nothing is deleted, so the history stays complete.

## What the columns mean

| You read | Meaning |
|---|---|
| **On** (MFA) | The person uses a second proof |
| **Required** (MFA) | The person must set it up at the next sign-in |
| **Off** (MFA) | The password is enough |
| **No expiry** (Password) | The password stays valid |
| **Expires soon** (Password) | The person has to change it in a few days |
| **Change required** (Password) | The next sign-in asks for a new password |

## If something does not look right

| You see | Do this |
|---|---|
| The buttons at the end of the line are missing | Move the table to the right, or use a wider window |
| The e-mail is refused | An account with this e-mail already exists. Look for it in the list |
| A role is refused | You cannot give a role that may do more than you. Ask an administrator with more rights |
| A person sees too little | Click **Scope…** and tick all the teams the person needs. The device must also have a team |
| You cannot stop your own account | This protects you. Another administrator has to do it |
