---
title: One application (SBOM)
purpose: The parts of one application, the holes in them and what changed since the last version.
version: current
status: Verified
---

# One application (SBOM)

> **Where to find it:** Application security › SBOM, then click an application
>
> **Who can use it:** *Security Engineer* and *Security Manager*. Only an *Organization Administrator* can delete.
>
> **If you do not see it:** an administrator turns on *SBOM* in [Settings › Modules](admin-modules.md).

![The holes in the parts of one application](img/sbom-subject.webp)

1. **Edit.** Change the name or the device where it runs.
2. **Re-match.** Check all parts again against the known holes.
3. **Import new version.** Add the list of parts of the new version.
4. **Vulnerabilities.** This tab shows the parts with holes.
5. **Fixed in.** The first version of the part without the hole.
6. **How it is included.** *Direct dependency* means your programmers chose the part. Another part can also bring it.

## What it is for

Use this page to tell your programmers exactly what to change: this part, from this version to that version. You also see if a new version of the application is better than the old one.

## Tell the programmers what to repair

1. Open the tab **Vulnerabilities**.
2. Start with the highest **Severity**.
3. Read **Component**. It shows the name and the version, for example `lodash@4.17.20`.
4. Read **Fixed in**. This is the version they need.
5. When they are ready, click **Import new version** and choose their new file.

The number of vulnerable components goes down. If the application is on a device, the findings follow.

## See what changed

![The changes between two versions](img/sbom-subject-changes.webp)

1. **Changes.** Open this tab. Choose the old version in **Compare with**.
2. **Added.** Parts that are new.
3. **Removed.** Parts that are gone.
4. **Upgraded.** Parts with a newer version. **Downgraded** shows parts that went back to an older one.

## What the tabs mean

| Tab | What you see |
|---|---|
| **Components** | All parts with their versions |
| **Vulnerabilities** | Parts with a security hole |
| **Licenses** | The rules of use of each part |
| **Dependency confusion** | Parts with the name of your own private parts that may come from a stranger |
| **Changes** | The difference between two versions |

**Export CycloneDX** saves the list as a file, for example for a customer who asks for it.

> [!WARNING]
> **Delete** removes the application and all its versions from this module. You cannot undo it.

## If something does not look right

| You see | Do this |
|---|---|
| Old numbers | Check the list **Version** at the top. The newest one is the present |
| No findings in the work list | Click **Edit** and choose the device in **Deployed on** |
| **Fixed in** is empty | No repaired version is known. Ask the programmers to use another part |
