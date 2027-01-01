---
title: Secret scanning repositories
purpose: The places with program code that VEYRS searches for forgotten passwords and keys.
version: current
status: Verified
---

# Secret scanning repositories

> **Where to find it:** Settings › Data intake › Secret scanning repositories
>
> **Who can use it:** *Security Engineer* and *Security Manager* can see the list. Adding, changing and deleting needs an *Organization Administrator*.
>
> **If you do not see it:** an administrator turns on *Secrets exposure* in [Settings › Modules](admin-modules.md).

![The list of repositories](img/secrets_exposure-repos.webp)

1. **Add repository.** Tell VEYRS about a new place with code.
2. **Token.** *Stored* means that VEYRS has a key to read it. *None* means it needs no key.
3. **Last scan.** When VEYRS read it last, and if that worked.
4. **Scan now.** Starts a search. It runs in the background.

## What it is for

A **repository** is the place where programmers keep their code. Add each important one here once. Then one click starts a new search; you do not upload files by hand. VEYRS only reads the code. It never changes it and does not keep it.

## Add a repository

![The window to add a repository](img/secrets_exposure-repos-add.webp)

1. **URL (https).** The address of the code. Your programmers know it.
2. **Mode.** *Git clone* reads the repository itself. *Archive* reads one packed file from the address.
3. **Branch.** Which line of versions to read. Leave it empty for the normal one.
4. **Read-only access token.** A key that can only read. VEYRS stores it locked and never shows it again.
5. **Asset.** The device that runs this code. Then each secret becomes a finding there.
6. **Add.** Saves the repository. Then click **Scan now** in its line.

> [!TIP]
> Ask for a key that can **only read**, and only this one repository. A key that can do everything is a danger itself.

You see the result in [Secret scans](secrets_exposure-scans.md). VEYRS searches only when you click **Scan now**, so do it often, for example every week.

## If something does not look right

| You see | Do this |
|---|---|
| **Failed**: the server refused the key | Click **Edit** and paste a new key |
| Secrets appear, but no findings | Click **Edit** and choose the **Asset** |
| You do not need a repository any more | Click **Delete**. The secrets already found stay in the list |
