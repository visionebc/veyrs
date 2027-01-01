---
title: Remediation scripts
purpose: Scripts that repair a security hole. A second person checks each one before anybody uses it.
version: current
status: Verified
---

# Remediation scripts

> **Where to find it:** Work › Remediation scripts
>
> **Who can use it:** *Security Engineer* and *Security Manager* can write and approve. An *Auditor* can read.
>
> **If you do not see it:** an administrator turns on *Remediation intelligence* in [Settings › Modules](admin-modules.md).

![The list of scripts](img/remediation_plus-scripts.webp)

1. **Status.** Show only drafts, or only scripts that wait for a check.
2. **Title.** What the script does. Click the line to open it.
3. **Status of the script.** Whether you may use it.
4. **Author.** Who wrote it.
5. **Approver.** Who checked it. This is always another person.

## What it is for

A **script** is a list of commands that a computer runs. One wrong command can stop a server. So two people look at every script: one writes it, another one approves it. You find the finished scripts here.

> [!NOTE]
> VEYRS never runs a script. You download it and run it yourself on the device.

You create a script in [Remediation intelligence](remediation_plus.md).

## Check and approve a script

1. Choose **In review** in **Status**.
2. Click the script and read it completely.
3. Click **Approve**, or click **Reject** and write why.

You cannot approve a script that you wrote or changed.

## Use an approved script

![The page of one script](img/remediation_plus-scripts-detail.webp)

1. **Download approved.** Saves the checked script as a file.
2. **Edit.** Changes the text. After that, the script is a draft again.
3. **Procedure.** The steps for the person who does the work.
4. **Verification.** How to see that the repair worked.
5. **Rollback.** How to go back if it did not.
6. **Script.** The commands.

> [!WARNING]
> **Download draft** gives you a text that is perhaps not checked. Do not run it on an important device.

## Send your own script to a check

1. Open your draft and read it.
2. Click **Edit** if you need to change something, and then **Save**.
3. Click **Submit for review**. The status changes to **In review**.

## What the statuses mean

| Status | Meaning |
|---|---|
| **Draft** | Somebody still writes it |
| **In review** | It waits for a second person |
| **Approved** | Checked. You may use it |
| **Rejected** | Not good yet. Read the review note, change it and submit it again |

## If something does not look right

| You see | Do this |
|---|---|
| VEYRS refuses your approval | You wrote or changed the script. Ask a colleague |
| An approved script is a draft again | Somebody changed it. **History** at the bottom shows who |
| **Download approved** is missing | The script is not approved yet |
