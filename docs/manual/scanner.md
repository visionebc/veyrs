---
title: Vulnerability scanner
purpose: One page that shows how the scans of VEYRS are going: which scanners answer, what waits in the queue and how the last scans ended.
version: current
status: Verified
---

# Vulnerability scanner

> **Where to find it:** Settings › Data intake › Vulnerability scanner
>
> **Who can use it:** everybody who can read the scanning agents, such as *Security Engineer* and *Security Manager*. You do not see it if active scanning is off.

![The scanner page: runners, engines and queue](img/scanner.webp)

1. **Import scan results.** Go to the page where you upload a report of another scanner.
2. **Runner.** How many scanning programs VEYRS knows, with their names. Another word for a runner is **agent**.
3. **Last check-in.** When an agent last said "I am here".
4. **Engines on the runner.** The scan tools each agent has, and which ones it may use.
5. **Scan queue.** How many scans wait, failed or are complete, and the addresses that may be scanned.

## What it is for

A **scan** is a test: a program looks at a device from outside and searches for known security holes. A small program, the **agent**, does this work on its own machine. This page only shows; nothing starts from here. Open it to check that the scans really happen.

> [!TIP]
> To start a scan, go to [Scanning agents](admin-agents.md).

## Check that your scans work

1. Open **Settings › Data intake › Vulnerability scanner**.
2. Look at **Last check-in**. It must be a few minutes old, not days.
3. Look at **Last scan finished**. Is it as recent as you expect?
4. Go down to **Recent scans** and look for the word **Failed**.

## See the result of one scan

![The list of recent scans](img/scanner-recent.webp)

1. **Target.** The address that was scanned. Click the name to open the device.
2. **Profile.** *quick* tests the most important things. *full* tests more and takes longer.
3. **State.** How the scan ended.
4. **Output.** How much text the scanner wrote.
5. **Findings.** Click **imported** to see what the scan brought into VEYRS.

## What the words mean

| Word | Meaning |
|---|---|
| **Queued** | The scan waits for a free agent |
| **Completed** | The scan ended |
| **Failed** | The scan did not end well |
| **Authorised: Yes** | The agent may use this tool |
| **No — declared only** | The tool is on the machine, but VEYRS does not let the agent use it |
| **Target allow-list** | The only addresses that may be scanned |
| **Findings from a scan** | Problems a scan found. The others come from comparing the installed software with the list of known holes |

## If something does not look right

| You see | Do this |
|---|---|
| A warning that no runner has checked in | The agent is off or has no network. Ask the person who runs that machine to start it |
| A scan stays **Queued** | No agent is free, or the agent is offline. Look at [Scanning agents](admin-agents.md) |
| A scan is **Completed** but the **Output** is empty | This does not prove that the device is safe. Scan it again |
| The page is not in the menu | Active scanning is off. See [Scanning](admin-scanning.md) |
