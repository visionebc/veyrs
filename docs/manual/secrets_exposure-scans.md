---
title: Secret scans
purpose: The diary of all searches for passwords and keys: what was read, what was found and what failed.
version: current
status: Verified
---

# Secret scans

> **Where to find it:** Application security › Secret scans
>
> **Who can use it:** *Security Engineer* and *Security Manager*.
>
> **If you do not see it:** an administrator turns on *Secrets exposure* in [Settings › Modules](admin-modules.md).

![The list of searches](img/secrets_exposure-scans.webp)

1. **Kind.** *Uploaded file* is a file you chose. *Repository* is a place with program code.
2. **Status.** *Done* or *Failed*. A failed search shows the reason under it.
3. **Secrets found.** All secrets of this search, old and new.
4. **New.** Secrets that VEYRS did not know before.
5. **Skipped.** Files it did not read, and why. Pictures and programs are *binary* files.

## What it is for

"No secrets found" is good news only if the search really worked. Use this list to check that. **Files** must show about the number of files you expect.

## Check that the searches work

1. Look at the first lines. The newest search is at the top.
2. Read **Status**. All should say **Done**.
3. Compare **Files** with the line before for the same **Label**. A sudden small number is a warning sign.
4. If **New** is not 0, open [Secrets exposure](secrets_exposure.md) and take care of them.

## If something does not look right

| You see | Do this |
|---|---|
| **Failed**: the access was refused | The access key of the repository is old. Put a new one in [Secret scanning repositories](secrets_exposure-repos.md) |
| **Files** is 0 | The search read nothing. Read the reason under **Status** |
| The last search is old | Start a new one with **Scan now** in the list of repositories |
