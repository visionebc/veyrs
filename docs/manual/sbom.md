---
title: Software bills of materials
purpose: The list of parts inside each of your applications, and which of those parts are dangerous.
version: current
status: Verified
---

# Software bills of materials

> **Where to find it:** Application security › SBOM
>
> **Who can use it:** *Security Engineer* and *Security Manager* can read it and import lists.
>
> **If you do not see it:** an administrator turns on *SBOM* in [Settings › Modules](admin-modules.md).

![The list of applications and their parts](img/sbom.webp)

1. **Import SBOM.** Add the list of parts of one application.
2. **Vulnerable matches.** How many security holes VEYRS found in the parts.
3. **License risk.** The rules of use of the parts, sorted by kind.
4. **Search subjects.** Type a part of the name of an application.
5. **Deployed on.** The device where the application runs.
6. **Vulnerable.** The number of security holes in this application.

## What it is for

Programmers build applications with many ready-made parts from other people. One bad part makes the whole application weak. An **SBOM** is the list of these parts, like the ingredients on a food packet.

Use this screen when a new hole is in the news. You see at once which application contains the bad part.

## Add an application

You need a file from your programmers. Ask them for an SBOM in the format *CycloneDX* or *SPDX*.

![The window to import a list of parts](img/sbom-import.webp)

1. **Document.** Choose the file.
2. **SBOM subject.** The name of the application. Leave it empty to use the name in the file.
3. **Deployed on.** Choose the device where the application runs.
4. **Import.** VEYRS reads the file and checks every part.

> [!TIP]
> Always choose a device in **Deployed on**. Without a device, the problems stay on this screen and nobody gets work.

VEYRS checks the parts again every day. Import a new file after each new version of the application. VEYRS keeps the old list, so you can compare. Click a line to open [One application](sbom-subject.md).

## What the kinds of license mean

A **license** says what you may do with a part and what you must give back.

| Kind | In simple words |
|---|---|
| **Permissive** | You may use it almost freely |
| **Weak Copyleft** | You must share your changes to this part |
| **Strong Copyleft** | You may have to share your own program too |
| **Network Copyleft** | The same, even if people only use it over the network |
| **Unknown** | The file does not say it. Ask your programmers |

You decide what is allowed in [SBOM policy](sbom-config.md).

## If something does not look right

| You see | Do this |
|---|---|
| **No asset** in Deployed on | Open the application, click **Edit** and choose the device |
| The import says that it has warnings | Open the application and check that its parts are there |
| **Malicious packages** is not 0 | Tell your security team now. A part was made to do harm |
| All applications show 0 | Ask an administrator about the online check in [SBOM policy](sbom-config.md) |
