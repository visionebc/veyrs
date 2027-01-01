---
title: Secrets exposure
purpose: Passwords and keys that somebody left in a file or in program code, where other people can read them.
version: current
status: Verified
---

# Secrets exposure

> **Where to find it:** Application security › Secrets exposure
>
> **Who can use it:** *Security Engineer* and *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Secrets exposure* in [Settings › Modules](admin-modules.md).

![The list of passwords and keys found](img/secrets_exposure.webp)

1. **Scan a file or archive.** Look for passwords in a file of yours.
2. **Import a report.** Bring in the result of another search tool.
3. **Critical or high.** The number of the most dangerous ones.
4. **Filter.** Choose a status or type a word, then click here. At first you see only *Open*.
5. **Preview.** The first four and the last two characters. VEYRS never keeps the whole secret.
6. **Status.** Shows if somebody already took care of it.

## What it is for

A **secret** is a password, a key or a token that opens a system. Programmers sometimes forget one inside their code. Everybody who can read the code can then enter the system. This screen shows these secrets, so that you can change them.

> [!WARNING]
> Deleting the secret from the file is not enough. Somebody may have copied it. Always change the password or the key.

## Look into a file

![The window to scan a file](img/secrets_exposure-scan.webp)

1. **File.** Choose a file or a packed folder, for example a zip.
2. **Asset.** Choose the device that uses the file. Then each secret also becomes a [finding](findings.md).
3. **Repository label.** Write a name, so that you know later where it came from.
4. **Scan.** VEYRS reads the file in memory and does not keep it. A message says how many secrets are new.

## Take care of a secret

1. Click the line of the secret.
2. Follow [One secret](secrets_exposure-secret.md).

To look into program code without uploading files, use [Secret scanning repositories](secrets_exposure-repos.md).

## What the states mean

| Status | Meaning |
|---|---|
| **Open** | Nobody changed the secret yet. It is still dangerous |
| **Rotated** | There is a new password or key |
| **Revoked** | The secret does not work any more |
| **False positive** | It only looked like a secret |
| **Accepted** | Your company decided to live with it |

## If something does not look right

| You see | Do this |
|---|---|
| The list is empty | Choose **Any status** and click **Filter**. If it stays empty, scan a file |
| The same secret in several places | Open it. **Sightings** shows every place |
| Another scanner found secrets, but not this list | Click **Sync from findings** |
| You need the list for a meeting | Click **Export CSV** |
