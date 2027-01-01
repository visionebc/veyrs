---
title: Data sources
purpose: The place where security problems come into VEYRS from other scanners, and where tickets go out to other systems.
version: current
status: Verified
---

# Data sources

> **Where to find it:** Settings › Data intake › Data sources
>
> **Who can use it:** the *Security Manager* can import reports. Only an administrator adds or changes a connection.

![Importing a scan report](img/integrations.webp)

1. **Tabs.** The page has six parts. The most used one is *Scanner import*.
2. **Edit schedule / Import now.** For a connected scanner: change how often VEYRS reads it, or read it now.
3. **Format.** The kind of file. Leave *Detect from the file*.
4. **File.** Choose the report on your computer.
5. **Options.** What VEYRS may do with the file. Leave the boxes empty the first time.
6. **Review the import.** Shows what would happen. Nothing is saved yet.

## What it is for

Perhaps your company already has a scanner, for example Nessus. This page brings its results into VEYRS, so all the problems are in one list. You can upload a file, or connect the scanner so that VEYRS reads it alone.

## Import a scan report

1. Save the report in your scanner as a file, for example `.nessus` or `.csv`.
2. Open the tab **Scanner import** and choose the file in **File**.
3. Click **Review the import**. A summary appears below.

![The review of an import](img/integrations-review.webp)

1. **Rejected.** Rows VEYRS cannot use, with the reason. Here it does not know the device.
2. **Import.** Take the tick away from the rows you do not want.
3. **Cancel.** Close the review. Nothing changes.
4. **Import.** Save the ticked rows as [findings](findings.md).

> [!TIP]
> Many rows with an unknown device? Tick **Create assets the scanner reports but VEYRS does not know** and review again.

## Scanner connectors

![The connected scanners](img/integrations-scanners.webp)

1. **Add scanner connector.** Connect a new scanner.
2. **State.** Whether the connection is in use.
3. **Schedule.** How often VEYRS reads it, and the next time.
4. **Last error.** Why the last try failed.
5. **Buttons.** *Test* checks the connection. *Scans* chooses what to read. *Edit* changes it. *Sync* reads now.

To connect a scanner:

1. Click **Add scanner connector**. Fill in the name, the address and the keys of the scanner. Click **Add**.
2. Click **Test**. VEYRS tells you if the scanner answers.
3. Click **Scans** and tick the scans VEYRS may read.
4. Click **Edit**, tick **Enabled** and save.

> [!WARNING]
> **Delete** on a connector works at once. VEYRS does not ask again.

## Import runs

![The history of imports](img/integrations-runs.webp)

1. **Source.** The scanner. Click it to see its findings.
2. **Status.** *Complete* or *Failed*.
3. **Created.** New findings.
4. **Rejected.** Rows that were not used.
5. **Closed absent.** Findings that were closed because the scanner no longer reports them.

## ITSM connectors

An **ITSM** is the system where your company keeps its work orders, for example Jira or ServiceNow.

![The connected ticket systems](img/integrations-itsm.webp)

1. **Add connector.** Connect a ticket system.
2. **System.** Which product it is.
3. **Enabled.** Only a connector with *Yes* is used.
4. **Status read.** The last time VEYRS asked how the sent tickets are going.
5. **Buttons.** *Refresh status* asks now. *Delete* works at once, without a question.

## Webhooks and Documentation

A **webhook** is a message VEYRS sends to an address of yours when something happens. Click **Add webhook** and give a name and the address. Copy the secret: it is shown only once.

**Documentation** copies articles from VEYRS to Confluence, a wiki.

## If something does not look right

| You see | Do this |
|---|---|
| **Inert — no allowed scans** | Click **Scans** and tick at least one scan |
| The scanner does not accept the key | Make a new key in the scanner. Click **Edit** and enter it |
| A CSV file is refused | It needs one column with the title of the problem and one with the device |
