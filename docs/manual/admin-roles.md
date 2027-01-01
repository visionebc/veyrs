---
title: Roles
purpose: The list of roles. A role says what a person may do and what not.
version: current
status: Verified
---

# Roles

> **Where to find it:** Settings › Access › Roles
>
> **Who can use it:** people who can read roles, for example *Organization Administrator*.

![The list of roles](img/admin-roles.webp)

1. **Role.** The name. Click the small **i** beside it to read what the role can do.
2. **Slug.** The short name. You type it when you connect groups from another system.
3. **Built-in.** *Yes* means that the role comes with VEYRS.
4. **Permission catalogue.** The list of all single permissions, for specialists.

## What it is for

Look here before you give somebody a role. You only read on this screen. You give the role to a person in [Users](admin-users.md).

A **permission** is one small right, for example to read findings. A role is a package of permissions.

## Find the right role for a person

![What the role Asset Owner can and cannot do](img/admin-roles-info.webp)

1. Write down what the person has to do, for example "follow the tickets of my servers".
2. Click the **i** beside a role.
3. Read **Can** (1).
4. Read **Cannot** (2). This list is just as important.
5. Choose the smallest role that is enough. You can give more later.
6. Open [Users](admin-users.md) and give the role to the person.

> [!WARNING]
> *Organization Administrator* may do everything, also change how people sign in. Give it to very few people.

## What the common roles mean

| Role | For whom |
|---|---|
| **Organization Administrator** | The person who runs VEYRS for your organization |
| **Security Manager** | The person who leads the security work |
| **Security Engineer** | The person who works on findings and tickets every day |
| **SOC Analyst** | The person who examines alerts and cases |
| **Asset Owner** | The person who answers for some devices and follows their tickets |
| **Compliance Officer** | The person who checks the rules and the evidence |
| **Executive / CISO** | A manager who reads the overall state and may accept a risk |
| **Auditor** | A person who checks everything and changes nothing |
| **Read Only** | A person who only looks |

## If something does not look right

| You see | Do this |
|---|---|
| A person cannot open a screen | Click the **i** beside the role and read **Cannot**. Give another role if the person needs it |
| A person has the right role but sees few devices | The role is not the reason. Check **Scope…** in [Users](admin-users.md) |
| Two roles look the same | Compare the number in **Permissions**, then read both **Cannot** lists |
