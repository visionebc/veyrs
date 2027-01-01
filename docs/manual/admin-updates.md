---
title: Software update
purpose: Shows if there is a new version of VEYRS, and installs it.
version: current
status: Verified
---

# Software update

> **Where to find it:** Settings › Platform › Software update
>
> **Who can use it:** the administrators of the main organization.

![A new version is available](img/admin-updates.webp)

1. **Update method.** Where new versions may come from.
2. **Update available.** There is a newer version.
3. **Can be applied here.** Whether you can install it from this page.
4. **Check now.** Ask again if there is something new.
5. **Apply.** Install the new version.

## What it is for

New versions close security holes and repair errors. Install them soon. Each version has a **signature**, a kind of seal. VEYRS checks it and refuses a file that somebody changed.

## Install a new version

1. Choose a quiet time. Nobody can use VEYRS for some minutes.
2. Tell your colleagues.
3. Click **Check now**.
4. Open **Release notes** and read what is new.
5. Check that **Can be applied here** says *Yes*.
6. Click **Apply**, then **Queue the update**.
7. Wait some minutes and load the page again.
8. Look at **Recent updates**. It shows if the update worked.

VEYRS makes a backup first, then installs, then checks that everything works.

> [!WARNING]
> Do not switch the server off while the update runs.

## Install without the Internet

![Upload the files of a version](img/admin-updates-local.webp)

1. **Local update directory.** A folder on the server that can hold the files. The person who runs the server sets it.
2. **Upload the files of ONE release.** Choose the files of one version, all together.
3. **Upload.** Send them to VEYRS.

Get the files on a computer with Internet and bring them here. After the upload VEYRS checks the seal. Then you install the version in the same way.

## What the words mean

| Word | Meaning |
|---|---|
| **Signed packages only** | New versions come as sealed files |
| **Git repository only** | New versions come from a store for program code. Specialists set its address in **From the git repository** |
| **Both** | Both ways are allowed |
| **Signed** | The seal is there |
| **Install mode** | How VEYRS was installed on this server |

## If something does not look right

| You see | Do this |
|---|---|
| **Can be applied here** says *No* | Read the reason beside it. Give the shown command to the person who runs the server |
| The check does not answer | The server cannot reach the Internet. See [Network access](admin-network.md), or upload the files |
| The page does not open after some minutes | Wait some minutes more. Then tell the person who runs the server |
| The update failed | Read the line in **Recent updates** and send it to the person who runs the server |
